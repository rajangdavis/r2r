/// Static catalog entry describing a known r2r DSL domain compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainCatalogEntry {
    pub gem: &'static str,
    pub domain: &'static str,
    pub roots: &'static [&'static str],
    pub dir: &'static str,
    pub native: bool,
}

/// Canonical display ordering for the 8 r2r domains.
pub const DOMAIN_ORDER: &[&str] = &[
    "web", "ai", "terminal", "gpu", "audio", "video", "core", "compose",
];

/// All thirteen known r2r domain compilers.
pub const ENTRIES: &[DomainCatalogEntry] = &[
    DomainCatalogEntry {
        gem: "axum_dsl",
        domain: "web",
        roots: &[
            "application",
            "server",
            "http",
            "middleware",
            "sql",
            "views",
            "jobs",
            "model",
            "controller",
            "routes",
            "concern",
            "application_controller",
        ],
        dir: "axum_dsl",
        native: true,
    },
    DomainCatalogEntry {
        gem: "rmcp_dsl",
        domain: "ai",
        roots: &["mcp"],
        dir: "rmcp_dsl",
        native: true,
    },
    DomainCatalogEntry {
        gem: "clap_dsl",
        domain: "terminal",
        roots: &["cli"],
        dir: "clap_dsl",
        native: true,
    },
    DomainCatalogEntry {
        gem: "gpui_dsl",
        domain: "gpu",
        roots: &["ui"],
        dir: "gpui_dsl",
        native: true,
    },
    DomainCatalogEntry {
        gem: "ratatui_dsl",
        domain: "terminal",
        roots: &["tui"],
        dir: "ratatui_dsl",
        native: true,
    },
    DomainCatalogEntry {
        gem: "jiff_dsl",
        domain: "core",
        roots: &["temporal"],
        dir: "jiff_dsl",
        native: true,
    },
    DomainCatalogEntry {
        gem: "glsl_dsl",
        domain: "gpu",
        roots: &["shader"],
        dir: "glsl_dsl",
        native: true,
    },
    DomainCatalogEntry {
        gem: "fframes_dsl",
        domain: "video",
        roots: &["video"],
        dir: "crates/r2r-fframes",
        native: true,
    },
    DomainCatalogEntry {
        gem: "r2r-zero-dsl",
        domain: "core",
        roots: &["core"],
        dir: "crates/r2r-zero-dsl",
        native: true,
    },
    DomainCatalogEntry {
        gem: "r2r-midir",
        domain: "audio",
        roots: &["midi"],
        dir: "crates/r2r-midir",
        native: true,
    },
    DomainCatalogEntry {
        gem: "r2r-audio",
        domain: "audio",
        roots: &["audio"],
        dir: "crates/r2r-audio",
        native: true,
    },
    DomainCatalogEntry {
        gem: "r2r-dsp",
        domain: "audio",
        roots: &["dsp"],
        dir: "crates/r2r-dsp",
        native: true,
    },
    DomainCatalogEntry {
        gem: "r2r-nsh",
        domain: "gpu",
        roots: &["nsh"],
        dir: "crates/r2r-nsh",
        native: true,
    },
];

/// Native multi-domain composition catalog entry (`compose :name do ... end`).
pub const COMPOSE_ENTRY: DomainCatalogEntry = DomainCatalogEntry {
    gem: "r2r-compose",
    domain: "compose",
    roots: &["compose"],
    dir: "crates/r2r-compose",
    native: true,
};

/// Find a catalog entry by compiler crate/gem name, domain name, or any of its root keywords.
pub fn find_entry_by_name(query: &str) -> Option<&'static DomainCatalogEntry> {
    if matches!(query, "compose" | "r2r-compose" | "compose_dsl") {
        return Some(&COMPOSE_ENTRY);
    }
    let q = match query {
        "axum" | "r2r-axum" => "axum_dsl",
        "rmcp" | "r2r-rmcp" | "ai" => "rmcp_dsl",
        "clap" | "r2r-clap" => "clap_dsl",
        "gpui" | "r2r-gpui" => "gpui_dsl",
        "ratatui" | "r2r-ratatui" => "ratatui_dsl",
        "jiff" | "r2r-jiff" => "jiff_dsl",
        "glsl" | "r2r-glsl" => "glsl_dsl",
        "fframes" | "r2r-fframes" | "fframes_dsl" | "video" => "fframes_dsl",
        "core" | "zero" | "zero_core" | "r2r-zero-dsl" => "r2r-zero-dsl",
        "midir" | "midir_dsl" | "r2r-midir" | "midi" => "r2r-midir",
        "audio" | "r2r-audio" | "audio_dsl" => "r2r-audio",
        "dsp" | "r2r-dsp" | "dsp_dsl" => "r2r-dsp",
        "nsh" | "r2r-nsh" | "nsh_dsl" => "r2r-nsh",
        other => other,
    };
    ENTRIES
        .iter()
        .find(|e| e.gem == q)
        .or_else(|| ENTRIES.iter().find(|e| e.roots.contains(&q)))
        .or_else(|| ENTRIES.iter().find(|e| e.domain == q))
}

/// Find a catalog entry owning a given top-level DSL root keyword.
pub fn find_entry_by_root(root: &str) -> Option<&'static DomainCatalogEntry> {
    if root == "compose" {
        return Some(&COMPOSE_ENTRY);
    }
    ENTRIES.iter().find(|e| e.roots.contains(&root))
}

/// Return an idiomatic starter `.rbst` template for `gem` and `name`.
pub fn starter_template(gem: &str, name: &str) -> String {
    match gem {
        "axum_dsl" => format!(
            "# frozen_string_literal: true\n\n\
application \"{name}\", version: \"0.1.0\" do\n\
  set :rust, :none\n\
  set :port, 8080\n\n\
  get \"/\", description: \"Health check\" do\n\
    text(\"hello from {name}\")\n\
  end\n\
end\n"
        ),
        "rmcp_dsl" => format!(
            "# frozen_string_literal: true\n\n\
mcp \"{name}\", version: \"0.1.0\" do\n\
  params :GreetParams do\n\
    field :name, :string\n\
  end\n\n\
  tool :greet, params: :GreetParams, description: \"Greet a caller by name\" do\n\
    body do |name|\n\
      \"hello, #{{name}}!\"\n\
    end\n\
  end\n\n\
  transport :stdio\n\
end\n"
        ),
        "clap_dsl" => format!(
            "# frozen_string_literal: true\n\n\
cli \"{name}\", version: \"0.1.0\", about: \"Minimal r2r CLI starter\" do\n\
  args :GreetArgs do\n\
    arg :name, :string, help: \"Name to greet\"\n\
  end\n\n\
  command :greet, args: :GreetArgs, about: \"Print a greeting\" do\n\
    run do |name|\n\
      \"hello, #{{name}}!\"\n\
    end\n\
  end\n\
end\n"
        ),
        "gpui_dsl" => format!(
            "# frozen_string_literal: true\n\n\
ui \"{name}\" do\n\
  state do\n\
    field :count, :i64, default: 0\n\
  end\n\n\
  action :inc do\n\
    @count = @count + 1\n\
  end\n\n\
  view :Main do\n\
    column :size_full, p: 4 do\n\
      text \"Count: #{{@count}}\"\n\
      button \"+1\", on_click: :inc\n\
    end\n\
  end\n\
end\n"
        ),
        "ratatui_dsl" => format!(
            "# frozen_string_literal: true\n\n\
tui \"{name}\", backend: :buffer do\n\
  state do\n\
    field :count, :i64, default: 0\n\
  end\n\n\
  action :inc do\n\
    @count = @count + 1\n\
  end\n\n\
  action :quit do\n\
    quit!\n\
  end\n\n\
  key \"+\", :inc\n\
  key \"q\", :quit, always: true\n\n\
  view :Main do\n\
    vstack do\n\
      text \"Count: #{{@count}}\", len: 1\n\
    end\n\
  end\n\
end\n"
        ),
        "jiff_dsl" => format!(
            "# frozen_string_literal: true\n\n\
temporal \"{name}\" do\n\
  timezone :utc, \"UTC\"\n\
  format :iso_day, \"%Y-%m-%d\"\n\
end\n"
        ),
        "glsl_dsl" => format!(
            "# frozen_string_literal: true\n\n\
shader \"{name}\" do\n\
  precision :highp\n\
  target :glsl_es300, :wgsl\n\n\
  uniform :u_res,  :vec2,  default: [1280.0, 720.0]\n\
  uniform :u_time, :float, default: 0.0\n\n\
  fragment do\n\
    uv = gl_FragCoord.xy / u_res\n\
    col = vec3(uv.x, uv.y, 0.5 + 0.5 * sin(u_time))\n\
    vec4(col, 1.0)\n\
  end\n\
end\n"
        ),
        "fframes_dsl" | "r2r-fframes" | "fframes" | "video" => format!(
            "# frozen_string_literal: true\n\n\
video \"{name}\", version: \"0.1.0\" do\n\
  set :rust, :none\n\
  fps 30\n\
  size :landscape\n\
  duration seconds: 6.0\n\n\
  shader_layer :aurora, source: <<~RBST do\n\
    shader \"aurora\" do\n\
      target :sksl\n\
      uniform :u_time, :float, default: 0.0\n\
      uniform :u_speed, :float, default: 1.0, range: 0.0..4.0\n\
      fragment do\n\
        wave = 0.5 + 0.5 * sin(v_uv.x * 6.28318 + u_time * u_speed)\n\
        vec4(0.08 + 0.18 * wave, 0.14 + 0.34 * v_uv.y, 0.32 + 0.42 * wave, 1.0)\n\
      end\n\
    end\n\
  RBST\n\
    uniform :u_speed, 1.2\n\
  end\n\n\
  scene :intro, duration: 6.0 do\n\
    shader :aurora, x: 0, y: 0, width: 1920, height: 1080, rx: 24 do\n\
      uniform :u_speed, animate: {{ from: 0.8, to: 1.8, start: 0.0, stop: 6.0, easing: :ease_in_out }}\n\
    end\n\
    text \"{name}\", x: 960, y: 540, font_family: \"sans-serif\", font_size: 72, fill: \"#ffffff\", text_anchor: \"middle\" do\n\
      animate :opacity, at: 0.0, to_time: 1.0, from: 0.0, to: 1.0, easing: :ease_out\n\
    end\n\
  end\n\
end\n"
        ),
        "r2r-zero-dsl" | "core" | "zero_core" | "zero" => format!(
            "# frozen_string_literal: true\n\n\
core \"{name}\", version: \"0.1.0\" do\n\
  set :profile, :no_std_core\n\
  set :rust, :none\n\
  const :MAX_COUNT, :u64, 1_000\n\n\
  state :Counter do\n\
    field :count, :u64, default: 0, min: 0, max: 1_000\n\
    invariant :bounded do |s|\n\
      s.count <= MAX_COUNT\n\
    end\n\
  end\n\n\
  step :increment, state: :Counter, returns: :u64 do\n\
    param :delta, :u64, min: 1, max: 100\n\
    body do |state, delta|\n\
      next_val = state.count.saturating_add(delta)\n\
      state.count = if next_val > MAX_COUNT\n\
        MAX_COUNT\n\
      else\n\
        next_val\n\
      end\n\
      state.count\n\
    end\n\
  end\n\n\
  law :monotonic_increment, cases: 64 do\n\
    forall :delta, :u64, min: 1, max: 100\n\
    body do |delta|\n\
      c = Counter.new\n\
      before = c.count\n\
      after = c.increment(delta)\n\
      after >= before\n\
    end\n\
  end\n\
end\n"
        ),
        "r2r-audio" | "audio" | "audio_dsl" => format!(
            "# frozen_string_literal: true\n\n\
audio \"{name}\", version: \"0.1.0\" do\n\
  set :rust, :none\n\
  set :sample_rate, 44100\n\
  set :channels, 1\n\
  set :block_size, 256\n\
  set :ring_capacity, 8192\n\n\
  input :mic, backend: :cpal, match: \"Default\", channels: 1\n\n\
  stft :transients, from: :mic, fft_size: 1024, hop_size: 256, window: :hann, hpss: true, low_band_hz: 70..250\n\
  cqt  :harmony,    from: :mic, bins_per_octave: 36, min_hz: 32.7, max_hz: 4186.0, hop_size: 512\n\n\
  frame :analysis, from: :harmony, stft: :transients, threshold: 0.15\n\n\
  law :a440_sine do\n\
    assert_sine_pc freq_hz: 440.0, expected_pc: 9\n\
  end\n\
end\n"
        ),
        "r2r-dsp" | "dsp" | "dsp_dsl" => format!(
            "# frozen_string_literal: true\n\n\
dsp \"{name}\", version: \"0.1.0\" do\n\
  set :rust, :none\n\
  set :sample_rate, 48000\n\
  set :channels, 2\n\
  set :block_size, 128\n\
  set :target, :all\n\n\
  param :drive,  type: :float, min: 0.0,  max: 24.0,    default: 6.0,    unit: :db,     curve: :linear, smooth_ms: 5.0\n\
  param :cutoff, type: :float, min: 80.0, max: 18000.0, default: 6000.0, unit: :hz,     curve: :log,    smooth_ms: 8.0\n\
  param :mix,    type: :float, min: 0.0,  max: 1.0,     default: 1.0,    unit: :linear, curve: :linear, smooth_ms: 5.0\n\
  param :bypass, type: :bool,  default: false\n\n\
  node :sat,  :tanh_drive, drive: :drive\n\
  node :filt, :lowpass,    cutoff: :cutoff, q: 0.707\n\
  node :wet,  :mix,        mix: :mix\n\n\
  chain [:input, :sat, :filt, :wet, :output]\n\n\
  law :no_nan_output\n\
  law :bypass_identity\n\
end\n"
        ),
        "r2r-midir" | "midir" | "midir_dsl" | "midi" => format!(
            "# frozen_string_literal: true\n\n\
midi \"{name}\", version: \"0.1.0\" do\n\
  set :rust, :none\n\
  set :ignore, :active_sensing\n\n\
  input  :controller, match: \"Controller\"\n\
  output :synth,      match: \"Synth\"\n\n\
  device :synth_rig, port: :synth, channel: 1 do\n\
    cc :cutoff, number: 74, range: 0..127\n\
    pc :patch, range: 0..15\n\
    sysex :handshake, hex: \"F0 00 20 6B 7F F7\"\n\
  end\n\n\
  on :cc, from: :controller, channel: 1, cc: 74 do\n\
    send_cc :synth, channel: 1, cc: 74\n\
  end\n\n\
  analyze :harmony, from: :controller, mode: :chroma_dft, decay_ms: 250\n\n\
  law :synth_rig_bytes do\n\
    assert_cc :synth_rig, :cutoff, value: 64, bytes: \"B0 4A 40\"\n\
    assert_sysex :synth_rig, :handshake, bytes: \"F0 00 20 6B 7F F7\"\n\
  end\n\
end\n"
        ),
        "compose" | "r2r-compose" | "compose_dsl" => format!(
            "# frozen_string_literal: true\n\n\
compose :{name} do\n\
  shape :ping_req do\n\
    field :msg, :string\n\
  end\n\n\
  part :cli, dsl: :cli\n\
  part :core, dsl: :zero_core\n\n\
  output :binary do\n\
    entry :cli\n\
    connect :cli, to: :core, over: :direct do\n\
      operation :ping, takes: :ping_req, gives: :string, effects: [:pure]\n\
    end\n\
  end\n\
end\n"
        ),
        other => {
            let root = find_entry_by_name(other)
                .and_then(|e| e.roots.first().copied())
                .unwrap_or(other);
            format!("# frozen_string_literal: true\n\n{root} \"{name}\" do\nend\n")
        }
    }
}
