use crate::ir::QuantFormat;
use serde::{Deserialize, Serialize};

/// Feed-forward variant used by the JEPA predictor trunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JepaFfnKind {
    SwiGlu,
}

impl JepaFfnKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SwiGlu => "swiglu",
        }
    }
}

/// Joint-embedding predictive architecture declared by the jepa directive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JepaSpec {
    pub name: String,
    pub state_dim: usize,
    pub action_vocab: usize,
    pub predictor_layers: usize,
    pub predictor_dim: usize,
    pub predictor_heads: usize,
    pub predictor_ffn: JepaFfnKind,
    pub predictor_hidden: usize,
    pub quant: QuantFormat,
    pub max_k: usize,
    pub escalate_energy: f32,
    pub escalate_surprise: f32,
}

/// Schema fingerprint source for a director agent runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaFpPin {
    FromCatalog,
    Pinned,
}

impl SchemaFpPin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FromCatalog => "from_catalog",
            Self::Pinned => "pinned",
        }
    }
}

/// Taint policy for the director loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintPolicy {
    Strict,
    Audit,
}

impl TaintPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Audit => "audit",
        }
    }
}

/// Role played by one director inside the SLM -> JEPA -> r2r -> SLM loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectorRole {
    FrontEnd,
    Refiner,
}

impl DirectorRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FrontEnd => "front_end",
            Self::Refiner => "refiner",
        }
    }
}

/// Agent runtime declared by the agent_runtime directive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentRuntimeSpec {
    pub name: String,
    pub schema_fp: SchemaFpPin,
    pub roles: Vec<DirectorRole>,
    pub max_steps: usize,
    pub taint_policy: TaintPolicy,
    pub allow_tools: Vec<String>,
    pub deny_unscoped: bool,
}

/// Static JEPA weights plus shared-arena scratch budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JepaLayout {
    pub weight_bytes: u64,
    pub scratch_bytes: u64,
    pub peak_sram_tile_bytes: u64,
    pub encoder_weight_bytes: u64,
    pub action_embed_bytes: u64,
    pub predictor_weight_bytes: u64,
    pub norm_bytes: u64,
}

/// Tools that mutate the host or execute arbitrary commands.
pub fn is_privileged_tool(tool: &str) -> bool {
    matches!(
        tool,
        "apply"
            | "edit"
            | "hunks"
            | "patch"
            | "write"
            | "delete"
            | "exec"
            | "shell"
            | "run_hook"
            | "save"
            | "accept"
    )
}

/// Tool names that grant an unbounded authority surface.
pub fn is_wildcard_tool(tool: &str) -> bool {
    matches!(tool, "*" | "all" | "any")
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    const DIRECTOR: &str = r#"slm "director_ir", version: "0.1.0" do
  target chip: :cpu_scalar, sram_budget: 1.mb, dram_budget: 64.mb
  arch dim: 32, layers: 1, vocab: 32, max_seq: 8, quant: :f32, tie_embeddings: true
  attention heads: 2, kv_heads: 1, head_dim: 16, qk_norm: false, rope_theta: 10000.0
  ffn :swiglu, hidden: 32
  jepa :tool_director do
    state_dim 32
    action_vocab 8
    predictor layers: 2, dim: 32, heads: 4, hidden: 64
    quant :q8_0_f16
    horizon max_k: 2
  end
  agent_runtime :director_loop do
    roles [:front_end, :refiner]
    max_steps 8
    taint_policy :strict
    allow_tools [:inspect_catalog, :check, :grammar, :law, :search, :apply]
    deny_unscoped true
  end
  law :jepa_fits_budget
  law :chip_budget_verified
end
"#;

    #[test]
    fn emitted_jepa_layout_compiles_with_rustc_and_const_proofs() {
        let ir = crate::compile("director_ir.rbst", DIRECTOR).expect("compile");
        let files = crate::emit::files(&ir);
        let layout = files.get("src/layout.rs").expect("layout emitted");
        let dir = std::env::temp_dir().join(format!("r2r_slm_jepa_layout_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let src = dir.join("layout.rs");
        std::fs::write(&src, layout).expect("write layout");
        let out = Command::new("rustc")
            .args([
                "--edition",
                "2021",
                "--crate-type",
                "lib",
                "--crate-name",
                "jepa_layout",
                "-D",
                "warnings",
            ])
            .arg(&src)
            .arg("--out-dir")
            .arg(&dir)
            .output()
            .expect("spawn rustc");
        assert!(
            out.status.success(),
            "emitted JEPA layout failed rustc:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
