use r2r_core::{Domain, Effect, Profiler};
use r2r_midir::{compile, MidirDomain};

const GOLDCREST_LIVE: &str = r#"
midi "goldcrest_live", version: "0.2.0" do
  set :rust, :none
  set :ignore, :active_sensing

  input  :controller, match: "Controller"
  input  :virt_in,    virtual: true, name: "Goldcrest In"
  output :pedalboard, match: "Morningstar"
  output :virt_out,   virtual: true, name: "Goldcrest Out"

  device :meris, port: :pedalboard, channel: 2 do
    cc :gain, number: 14, range: 0..127
    cc :mix,  number: 15, range: 0...128
    pc :preset, range: 0..15
    sysex :handshake, hex: "F0 00 20 6B 7F F7"
  end

  on :cc, from: :controller, channel: 1, cc: 14 do
    send_cc :pedalboard, channel: 2, cc: 14
    forward :virt_out
    log "cc14"
  end

  on :note_on, from: :virt_in do
    send_pc :pedalboard, channel: 2, program: 3
    send_sysex :pedalboard, preset: :handshake
  end

  analyze :harmony, from: :controller, mode: :chroma_dft, decay_ms: 250

  law :meris_checks do
    assert_cc :meris, :gain, value: 64, bytes: "B1 0E 40"
    assert_pc :meris, :preset, value: 5, bytes: "C1 05"
    assert_sysex :meris, :handshake, bytes: "F0 00 20 6B 7F F7"
  end
end
"#;

fn assert_err_code(src: &str, expected: &str) {
    let err = compile("test.rbst", src).expect_err("expected compile error");
    assert!(
        err.diagnostics.iter().any(|d| d.code.as_deref() == Some(expected)),
        "expected error code {expected}, got: {:?}",
        err.diagnostics
    );
}

#[test]
fn compiles_and_emits_goldcrest_live() {
    let ir = compile("goldcrest_live.rbst", GOLDCREST_LIVE).expect("compile ok");
    assert_eq!(ir.name, "goldcrest_live");
    assert_eq!(ir.version, "0.2.0");
    assert!(ir.pure_dsl);
    assert_eq!(ir.devices.len(), 1);
    let dev = &ir.devices[0];
    // Inclusive 0..127 and exclusive 0...128 both normalize to (0, 127)
    assert_eq!((dev.ccs[0].min, dev.ccs[0].max), (0, 127));
    assert_eq!((dev.ccs[1].min, dev.ccs[1].max), (0, 127));
    assert_eq!(dev.sysexes[0].bytes, vec![0xF0, 0x00, 0x20, 0x6B, 0x7F, 0xF7]);

    let domain = MidirDomain;
    assert_eq!(domain.root_keyword(), "midi");
    assert_eq!(domain.domain(), "audio");
    assert_eq!(domain.name(), "r2r-midir");

    let mut p1 = Profiler::new("goldcrest_live.rbst", GOLDCREST_LIVE.len());
    let (r1, files) = domain
        .compile_emit("goldcrest_live.rbst", GOLDCREST_LIVE, &mut p1)
        .expect("compile_emit ok");
    let mut p2 = Profiler::new("goldcrest_live.rbst", GOLDCREST_LIVE.len());
    let r2 = domain
        .compile_check("goldcrest_live.rbst", GOLDCREST_LIVE, &mut p2)
        .expect("compile_check ok");

    // Deterministic ReflectionTable + r2r1: schema fingerprint
    assert_eq!(r1.compiler, "r2r-midir");
    assert_eq!(r1.domain, "audio");
    assert_eq!(r1.root_keyword, "midi");
    assert!(r1.pure_dsl);
    assert!(r1.schema_fp.starts_with("r2r1:"));
    assert_eq!(r1.schema_fp, r2.schema_fp);
    assert!(r1.types.iter().any(|t| t.name == "MidiAnalysisFrame"));
    assert!(r1.entrypoints.iter().any(|e| e.name == "meris_gain" && e.effects == vec![Effect::Pure]));
    assert!(r1.entrypoints.iter().any(|e| e.kind == "route" && e.effects == vec![Effect::Io]));
    assert_eq!(r1.laws.len(), 1);
    assert_eq!(r1.laws[0].target_effects, vec![Effect::Pure]);

    // Emitted Rust crate structure
    assert!(files["Cargo.toml"].contains("midir = \"0.10\""));
    assert!(files["src/lib.rs"].contains("#![forbid(unsafe_code)]"));
    assert!(files["src/lib.rs"].contains("pub mod analysis;"));
    assert!(files["src/main.rs"].contains("#![forbid(unsafe_code)]"));
    assert!(files["src/protocol.rs"].contains("pub struct MockTransport"));
    assert!(files["src/protocol.rs"].contains("pub fn meris_gain("));
    assert!(files["src/protocol.rs"].contains("fn law_meris_checks()"));
    assert!(files["src/analysis.rs"].contains("#[repr(C)]"));
    assert!(files["src/analysis.rs"].contains("pub struct MidiAnalysisFrame"));
    assert!(files["src/analysis.rs"].contains("0b0000_1001_0001"));
    assert!(files["src/runtime.rs"].contains("#[cfg(unix)]"));
    assert!(files["src/runtime.rs"].contains("#[cfg(not(unix))]"));
    assert!(files["src/runtime.rs"].contains("OnceLock<Mutex<HashMap<String, MidiOutputConnection>>>"));
    assert!(files["src/runtime.rs"].contains("midir::Ignore::ActiveSense"));
}

#[test]
fn omits_analysis_module_when_no_analyze_declared() {
    let src = r#"
midi "minimal" do
  output :out, match: "IAC"
end
"#;
    let files = MidirDomain.emit("min.rbst", src).expect("emit ok");
    assert!(!files.contains_key("src/analysis.rs"));
    assert!(!files["src/lib.rs"].contains("pub mod analysis;"));
}

#[test]
fn propagates_d10_fips_and_pqc_strict_flags() {
    let src = r#"
midi "hardened" do
  set :fips, :strict
  set :pqc, :strict
  output :out, match: "Synth"
end
"#;
    let mut prof = Profiler::new("hardened.rbst", src.len());
    let table = MidirDomain
        .compile_check("hardened.rbst", src, &mut prof)
        .expect("ok");
    assert!(table.fips_strict);
    assert!(table.pqc_strict);
    assert!(table.schema_fp.starts_with("r2r1:"));
}

#[test]
fn refuses_bad_root_and_syntax() {
    assert_err_code(r#"cli "wrong" do end"#, "E-MIDI-ROOT");
    assert_err_code(
        r#"
midi "bad_dir" do
  bogus_directive :x
end
"#,
        "E-MIDI-SYNTAX",
    );
}

#[test]
fn refuses_invalid_channels_and_u7_and_ranges() {
    assert_err_code(
        r#"
midi "bad_ch" do
  output :o, match: "Out"
  device :d, port: :o, channel: 0 do end
end
"#,
        "E-MIDI-CHANNEL",
    );
    assert_err_code(
        r#"
midi "bad_ch17" do
  output :o, match: "Out"
  device :d, port: :o, channel: 17 do end
end
"#,
        "E-MIDI-CHANNEL",
    );
    assert_err_code(
        r#"
midi "bad_u7_cc" do
  output :o, match: "Out"
  device :d, port: :o, channel: 1 do
    cc :x, number: 128
  end
end
"#,
        "E-MIDI-U7",
    );
    assert_err_code(
        r#"
midi "bad_u7_range" do
  output :o, match: "Out"
  device :d, port: :o, channel: 1 do
    cc :x, number: 10, range: 0..128
  end
end
"#,
        "E-MIDI-U7",
    );
    assert_err_code(
        r#"
midi "bad_range_inverted" do
  output :o, match: "Out"
  device :d, port: :o, channel: 1 do
    cc :x, number: 10, range: 100..50
  end
end
"#,
        "E-MIDI-RANGE",
    );
    assert_err_code(
        r#"
midi "bad_range_exclusive_empty" do
  output :o, match: "Out"
  device :d, port: :o, channel: 1 do
    cc :x, number: 10, range: 5...5
  end
end
"#,
        "E-MIDI-RANGE",
    );
}

#[test]
fn refuses_invalid_sysex_payloads() {
    for bad_hex in ["00 01 F7", "F0 01 02", "F0 80 F7", "F0 0 F7", "F0 ZZ F7", "F0"] {
        let src = format!(
            r#"
midi "bad_sx" do
  output :o, match: "Out"
  device :d, port: :o, channel: 1 do
    sysex :s, hex: "{bad_hex}"
  end
end
"#
        );
        assert_err_code(&src, "E-MIDI-SYSEX");
    }
}

#[test]
fn refuses_port_device_analyze_and_law_errors() {
    // Duplicate port
    assert_err_code(
        r#"
midi "dup_port" do
  input :p, match: "A"
  output :p, match: "B"
end
"#,
        "E-MIDI-PORT",
    );
    // Virtual port without name
    assert_err_code(
        r#"
midi "virt_no_name" do
  output :v, virtual: true
end
"#,
        "E-MIDI-PORT",
    );
    // Non-virtual port without match
    assert_err_code(
        r#"
midi "phys_no_match" do
  input :i
end
"#,
        "E-MIDI-PORT",
    );
    // Direction mismatch: device targeting input port
    assert_err_code(
        r#"
midi "dir_dev" do
  input :i, match: "In"
  device :d, port: :i, channel: 1 do end
end
"#,
        "E-MIDI-PORT",
    );
    // Direction mismatch: route reading from output port
    assert_err_code(
        r#"
midi "dir_route" do
  output :o, match: "Out"
  on :note_on, from: :o do
    log "hi"
  end
end
"#,
        "E-MIDI-PORT",
    );
    // Duplicate device name
    assert_err_code(
        r#"
midi "dup_dev" do
  output :o, match: "Out"
  device :d, port: :o, channel: 1 do end
  device :d, port: :o, channel: 2 do end
end
"#,
        "E-MIDI-DEVICE",
    );
    // Non-positive analyze decay_ms
    assert_err_code(
        r#"
midi "bad_decay" do
  input :i, match: "In"
  analyze :h, from: :i, mode: :chroma_dft, decay_ms: 0
end
"#,
        "E-MIDI-ANALYZE",
    );
    // Unknown CC in law
    assert_err_code(
        r#"
midi "bad_law" do
  output :o, match: "Out"
  device :d, port: :o, channel: 1 do
    cc :gain, number: 14
  end
  law :check do
    assert_cc :d, :missing, value: 64, bytes: "B0 0E 40"
  end
end
"#,
        "E-MIDI-LAW",
    );
    // Invalid hex in law
    assert_err_code(
        r#"
midi "bad_law_hex" do
  output :o, match: "Out"
  device :d, port: :o, channel: 1 do
    cc :gain, number: 14
  end
  law :check do
    assert_cc :d, :gain, value: 64, bytes: "B0 0E 4"
  end
end
"#,
        "E-MIDI-LAW",
    );
}

#[test]
fn refuses_cross_kind_duplicate_control_name() {
    assert_err_code(
        r#"
midi "dup_ctrl" do
  output :out, match: "Synth"
  device :d, port: :out, channel: 1 do
    cc :preset, number: 1
    pc :preset
  end
end
"#,
        "E-MIDI-DEVICE",
    );
}

#[test]
fn emitted_protocol_and_analysis_compile_and_pass_under_deny_warnings() {
    let files = MidirDomain
        .emit("goldcrest_live.rbst", GOLDCREST_LIVE)
        .expect("emit ok");
    let dir = std::env::temp_dir().join(format!("r2r_midir_smoke_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("protocol.rs"), &files["src/protocol.rs"]).expect("write protocol");
    std::fs::write(dir.join("analysis.rs"), &files["src/analysis.rs"]).expect("write analysis");
    std::fs::write(
        dir.join("lib.rs"),
        "#![forbid(unsafe_code)]\npub mod protocol;\npub mod analysis;\n",
    )
    .expect("write lib");
    let bin = dir.join("smoke_test");
    let compile = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(dir.join("lib.rs"))
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("run rustc");
    assert!(
        compile.status.success(),
        "rustc failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = std::process::Command::new(&bin).output().expect("run test bin");
    assert!(
        run.status.success(),
        "generated tests failed:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn midir_stub() -> r2r_core::StubCrate {
    r2r_core::StubCrate::new(
        "midir",
        r#"
use std::error::Error;
use std::fmt;
use std::marker::PhantomData;
use std::ops::BitOr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ignore(u8);

#[allow(non_upper_case_globals)]
impl Ignore {
    pub const None: Self = Self(0x00);
    pub const Sysex: Self = Self(0x01);
    pub const Time: Self = Self(0x02);
    pub const ActiveSense: Self = Self(0x04);
    pub const SysexAndTime: Self = Self(0x03);
    pub const SysexAndActiveSense: Self = Self(0x05);
    pub const TimeAndActiveSense: Self = Self(0x06);
    pub const All: Self = Self(0x07);
}

impl BitOr for Ignore {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitError;
impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("midir init error")
    }
}
impl Error for InitError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortInfoError;
impl fmt::Display for PortInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("midir port info error")
    }
}
impl Error for PortInfoError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendError;
impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("midir send error")
    }
}
impl Error for SendError {}

pub struct ConnectError<T>(T);
impl<T> ConnectError<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}
impl<T> fmt::Debug for ConnectError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectError")
    }
}
impl<T> fmt::Display for ConnectError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("midir connect error")
    }
}
impl<T> Error for ConnectError<T> {}

pub trait MidiIO {
    type Port: Clone;
    fn ports(&self) -> Vec<Self::Port>;
    fn port_count(&self) -> usize;
    fn port_name(&self, port: &Self::Port) -> Result<String, PortInfoError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MidiInputPort(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MidiOutputPort(String);

pub struct MidiInputConnection<T>(PhantomData<T>);
impl<T> MidiInputConnection<T> {
    pub fn close(self) -> (MidiInput, T) {
        unimplemented!("stub")
    }
}

pub struct MidiOutputConnection;
impl MidiOutputConnection {
    pub fn send(&mut self, _message: &[u8]) -> Result<(), SendError> {
        Ok(())
    }
}

pub struct MidiInput;
impl MidiInput {
    pub fn new(_client_name: &str) -> Result<Self, InitError> {
        Ok(Self)
    }
    pub fn ignore(&mut self, _flags: Ignore) {}
    pub fn connect<F, T: Send>(
        self,
        _port: &MidiInputPort,
        _port_name: &str,
        _callback: F,
        _data: T,
    ) -> Result<MidiInputConnection<T>, ConnectError<MidiInput>>
    where
        F: FnMut(u64, &[u8], &mut T) + Send + 'static,
    {
        Ok(MidiInputConnection(PhantomData))
    }
}

impl MidiIO for MidiInput {
    type Port = MidiInputPort;
    fn ports(&self) -> Vec<Self::Port> {
        Vec::new()
    }
    fn port_count(&self) -> usize {
        0
    }
    fn port_name(&self, port: &Self::Port) -> Result<String, PortInfoError> {
        Ok(port.0.clone())
    }
}

pub struct MidiOutput;
impl MidiOutput {
    pub fn new(_client_name: &str) -> Result<Self, InitError> {
        Ok(Self)
    }
    pub fn connect(
        self,
        _port: &MidiOutputPort,
        _port_name: &str,
    ) -> Result<MidiOutputConnection, ConnectError<MidiOutput>> {
        Ok(MidiOutputConnection)
    }
}

impl MidiIO for MidiOutput {
    type Port = MidiOutputPort;
    fn ports(&self) -> Vec<Self::Port> {
        Vec::new()
    }
    fn port_count(&self) -> usize {
        0
    }
    fn port_name(&self, port: &Self::Port) -> Result<String, PortInfoError> {
        Ok(port.0.clone())
    }
}

pub mod os {
    #[cfg(unix)]
    pub mod unix {
        use crate::{
            ConnectError, MidiInput, MidiInputConnection, MidiOutput, MidiOutputConnection,
        };
        use std::marker::PhantomData;

        pub trait VirtualInput<T: Send>: Sized {
            fn create_virtual<F>(
                self,
                port_name: &str,
                callback: F,
                data: T,
            ) -> Result<MidiInputConnection<T>, ConnectError<Self>>
            where
                F: FnMut(u64, &[u8], &mut T) + Send + 'static;
        }

        impl<T: Send> VirtualInput<T> for MidiInput {
            fn create_virtual<F>(
                self,
                _port_name: &str,
                _callback: F,
                _data: T,
            ) -> Result<MidiInputConnection<T>, ConnectError<Self>>
            where
                F: FnMut(u64, &[u8], &mut T) + Send + 'static,
            {
                Ok(MidiInputConnection(PhantomData))
            }
        }

        pub trait VirtualOutput: Sized {
            fn create_virtual(
                self,
                port_name: &str,
            ) -> Result<MidiOutputConnection, ConnectError<Self>>;
        }

        impl VirtualOutput for MidiOutput {
            fn create_virtual(
                self,
                _port_name: &str,
            ) -> Result<MidiOutputConnection, ConnectError<Self>> {
                Ok(MidiOutputConnection)
            }
        }
    }
}
"#,
    )
}

fn inline_midir_lib_stub(
    crate_name: &str,
    files: &std::collections::BTreeMap<String, String>,
) -> r2r_core::StubCrate {
    let mut lib_rs = String::from("#![forbid(unsafe_code)]\n");
    if let Some(analysis) = files.get("src/analysis.rs") {
        lib_rs.push_str("pub mod analysis {\n");
        lib_rs.push_str(analysis);
        lib_rs.push_str("\n}\n");
    }
    lib_rs.push_str("pub mod protocol {\n");
    lib_rs.push_str(&files["src/protocol.rs"]);
    lib_rs.push_str("\n}\npub mod runtime {\n");
    lib_rs.push_str(&files["src/runtime.rs"]);
    lib_rs.push_str("\n}\n");
    r2r_core::StubCrate::new(crate_name, lib_rs).with_dep("midir")
}

#[test]
fn emitted_full_crate_composed_and_bin_compile_with_midir_stub() {
    let files = MidirDomain
        .emit("goldcrest_live.rbst", GOLDCREST_LIVE)
        .expect("emit ok");
    let stub = midir_stub();

    r2r_core::check_crate_with_stubs(
        "midir_full_lib",
        &files,
        "src/lib.rs",
        "lib",
        std::slice::from_ref(&stub),
    )
    .expect("full emitted midir crate (including runtime.rs) must compile with -D warnings");

    r2r_core::run_tests_with_stubs(
        "midir_full_tests",
        &files,
        "src/lib.rs",
        std::slice::from_ref(&stub),
    )
    .expect("full emitted midir crate unit tests must pass under -D warnings");

    r2r_core::check_composed_module_with_stubs(
        "midir_composed",
        "midi",
        &files,
        std::slice::from_ref(&stub),
    )
    .expect("composed `pub mod midi` (including runtime.rs & analysis.rs) must compile with -D warnings");

    let lib_stub = inline_midir_lib_stub("goldcrest_live", &files);
    r2r_core::check_crate_with_stubs(
        "midir_full_bin",
        &files,
        "src/main.rs",
        "bin",
        &[stub, lib_stub],
    )
    .expect("emitted src/main.rs must compile as bin under -D warnings");
}

#[test]
fn emitted_physical_only_midir_spec_compiles_with_midir_stub() {
    const PHYSICAL_ONLY: &str = r#"
midi "physical_only", version: "0.1.0" do
  set :rust, :none
  set :ignore, :sysex_and_time

  input  :keys,  match: "Keystep"
  output :synth, match: "Prophet"

  device :prophet, port: :synth, channel: 1 do
    cc :cutoff, number: 74, range: 0..127
  end
end
"#;
    let files = MidirDomain
        .emit("physical_only.rbst", PHYSICAL_ONLY)
        .expect("emit ok");
    assert!(!files.contains_key("src/analysis.rs"));
    let stub = midir_stub();

    r2r_core::check_crate_with_stubs(
        "midir_phys_lib",
        &files,
        "src/lib.rs",
        "lib",
        std::slice::from_ref(&stub),
    )
    .expect("physical-only midir crate must compile with -D warnings");

    r2r_core::check_composed_module_with_stubs(
        "midir_phys_composed",
        "midi",
        &files,
        std::slice::from_ref(&stub),
    )
    .expect("physical-only composed `pub mod midi` must compile with -D warnings");

    let lib_stub = inline_midir_lib_stub("physical_only", &files);
    r2r_core::check_crate_with_stubs(
        "midir_phys_bin",
        &files,
        "src/main.rs",
        "bin",
        &[stub, lib_stub],
    )
    .expect("physical-only src/main.rs must compile as bin under -D warnings");
}

#[test]
fn emitted_runtime_output_helpers_end_to_end_with_mock_ports() {
    const SPEC: &str = r#"
midi "rig_out", version: "0.1.0" do
  output :synth, match: "Alpha Synth"
end
"#;
    let mut files = MidirDomain.emit("rig_out.rbst", SPEC).expect("emit ok");
    let stub = r2r_core::StubCrate::new(
        "midir",
        r#"#![allow(dead_code)]
use std::error::Error;
use std::fmt;
use std::marker::PhantomData;
use std::sync::{Mutex, OnceLock};

static SENT: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();
pub fn take_sent() -> Vec<Vec<u8>> {
    std::mem::take(&mut *SENT.get_or_init(|| Mutex::new(Vec::new())).lock().unwrap())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ignore(u8);
impl Ignore {
    pub const None: Ignore = Ignore(0);
    pub const Sysex: Ignore = Ignore(1);
    pub const Time: Ignore = Ignore(2);
    pub const ActiveSense: Ignore = Ignore(4);
    pub const SysexAndTime: Ignore = Ignore(3);
    pub const All: Ignore = Ignore(7);
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct InitError;
impl fmt::Display for InitError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("init") } }
impl Error for InitError {}
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct PortInfoError;
impl fmt::Display for PortInfoError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("port") } }
impl Error for PortInfoError {}
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct SendError;
impl fmt::Display for SendError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("send") } }
impl Error for SendError {}
pub struct ConnectError<T>(T);
impl<T> fmt::Debug for ConnectError<T> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("conn") } }
impl<T> fmt::Display for ConnectError<T> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("conn") } }
impl<T> Error for ConnectError<T> {}
pub trait MidiIO {
    type Port: Clone;
    fn ports(&self) -> Vec<Self::Port>;
    fn port_count(&self) -> usize;
    fn port_name(&self, port: &Self::Port) -> Result<String, PortInfoError>;
}
#[derive(Debug, Clone, PartialEq, Eq)] pub struct MidiInputPort(String);
#[derive(Debug, Clone, PartialEq, Eq)] pub struct MidiOutputPort(String);
pub struct MidiInputConnection<T>(PhantomData<T>);
pub struct MidiOutputConnection;
impl MidiOutputConnection {
    pub fn send(&mut self, msg: &[u8]) -> Result<(), SendError> {
        SENT.get_or_init(|| Mutex::new(Vec::new())).lock().unwrap().push(msg.to_vec());
        Ok(())
    }
}
pub struct MidiInput;
impl MidiInput {
    pub fn new(_: &str) -> Result<Self, InitError> { Ok(Self) }
    pub fn ignore(&mut self, _: Ignore) {}
    pub fn connect<F, T: Send>(self, _: &MidiInputPort, _: &str, _: F, _: T) -> Result<MidiInputConnection<T>, ConnectError<MidiInput>>
    where F: FnMut(u64, &[u8], &mut T) + Send + 'static { Ok(MidiInputConnection(PhantomData)) }
}
impl MidiIO for MidiInput {
    type Port = MidiInputPort;
    fn ports(&self) -> Vec<Self::Port> { Vec::new() }
    fn port_count(&self) -> usize { 0 }
    fn port_name(&self, p: &Self::Port) -> Result<String, PortInfoError> { Ok(p.0.clone()) }
}
pub struct MidiOutput;
impl MidiOutput {
    pub fn new(_: &str) -> Result<Self, InitError> { Ok(Self) }
    pub fn connect(self, _: &MidiOutputPort, _: &str) -> Result<MidiOutputConnection, ConnectError<MidiOutput>> {
        Ok(MidiOutputConnection)
    }
}
impl MidiIO for MidiOutput {
    type Port = MidiOutputPort;
    fn ports(&self) -> Vec<Self::Port> {
        vec![MidiOutputPort("Alpha Synth".into()), MidiOutputPort("Beta Pedal".into())]
    }
    fn port_count(&self) -> usize { 2 }
    fn port_name(&self, p: &Self::Port) -> Result<String, PortInfoError> { Ok(p.0.clone()) }
}
pub mod os {
    #[cfg(unix)]
    pub mod unix {
        use crate::{ConnectError, MidiInput, MidiInputConnection, MidiOutput, MidiOutputConnection};
        use std::marker::PhantomData;
        pub trait VirtualInput<T: Send>: Sized {
            fn create_virtual<F>(self, _: &str, _: F, _: T) -> Result<MidiInputConnection<T>, ConnectError<Self>>
            where F: FnMut(u64, &[u8], &mut T) + Send + 'static;
        }
        impl<T: Send> VirtualInput<T> for MidiInput {
            fn create_virtual<F>(self, _: &str, _: F, _: T) -> Result<MidiInputConnection<T>, ConnectError<Self>>
            where F: FnMut(u64, &[u8], &mut T) + Send + 'static { Ok(MidiInputConnection(PhantomData)) }
        }
        pub trait VirtualOutput: Sized {
            fn create_virtual(self, _: &str) -> Result<MidiOutputConnection, ConnectError<Self>>;
        }
        impl VirtualOutput for MidiOutput {
            fn create_virtual(self, _: &str) -> Result<MidiOutputConnection, ConnectError<Self>> { Ok(MidiOutputConnection) }
        }
    }
}
"#,
    );

    let extra_test = r#"
#[cfg(test)]
mod mock_port_e2e_tests {
    use crate::runtime;

    #[test]
    fn transport_helpers_roundtrip_over_mock_ports() {
        assert_eq!(runtime::outputs(), vec!["Alpha Synth".to_string(), "Beta Pedal".to_string()]);
        assert_eq!(runtime::list_outputs(), "Alpha Synth\nBeta Pedal");
        assert!(runtime::connect("alpha"));
        assert!(!runtime::connect("Nonexistent"));

        let _ = midir::take_sent();
        assert_eq!(runtime::send_bytes("Alpha Synth", &[0xF8]).unwrap(), 1);
        assert_eq!(
            runtime::send_cc("alpha", 2, 74, 100),
            "sent 3 bytes to \"alpha\" (CC ch=2 cc=74 val=100)"
        );
        assert_eq!(
            runtime::send_pc("BETA PEDAL", 3, 12),
            "sent 2 bytes to \"BETA PEDAL\" (PC ch=3 prog=12)"
        );
        assert_eq!(
            runtime::send_hex("Alpha Synth", "F0 00 20 F7"),
            "sent 4 bytes to \"Alpha Synth\""
        );
        assert_eq!(
            runtime::send_sysex("Alpha Synth", "f07ef7"),
            "sent 3 bytes to \"Alpha Synth\""
        );
        assert_eq!(
            runtime::send_session("beta", "F0 01 F7\n\nF0 02 03 F7", 0),
            "sent 2 frame(s) (7 bytes) to \"Beta Pedal\""
        );
        runtime::send_cc_quiet("alpha", 1, 14, 72);
        runtime::send_cc_quiet("alpha", 0, 14, 72);
        runtime::send_pc_quiet("beta", 4, 7);
        runtime::send_hex_quiet("alpha", "F0 0A F7");
        runtime::reset();

        assert_eq!(
            midir::take_sent(),
            vec![
                vec![0xF8],
                vec![0xB1, 74, 100],
                vec![0xC2, 12],
                vec![0xF0, 0x00, 0x20, 0xF7],
                vec![0xF0, 0x7E, 0xF7],
                vec![0xF0, 0x01, 0xF7],
                vec![0xF0, 0x02, 0x03, 0xF7],
                vec![0xB0, 14, 72],
                vec![0xC3, 7],
                vec![0xF0, 0x0A, 0xF7],
            ]
        );

        assert_eq!(runtime::frame_pace_ms("Alpha Synth", 3), 6);
        assert_eq!(runtime::frame_pace_ms("WIDI Bluetooth", 39), 39);
        assert!(runtime::is_bluetooth_port("WIDI BLE"));
        assert!(!runtime::is_bluetooth_port("Alpha Synth"));

        for val in 1..=6 {
            runtime::send_cc_quiet("alpha", 1, 20 + val, val * 10);
        }
        runtime::send_hex_quiet("alpha", "F0 00 20 6B 01 F7");
        runtime::send_hex_quiet("alpha", "F0 00 20 6B 02 F7");
        runtime::flush_quiet();

        assert_eq!(
            midir::take_sent(),
            vec![
                vec![0xB0, 21, 10],
                vec![0xB0, 22, 20],
                vec![0xB0, 23, 30],
                vec![0xB0, 24, 40],
                vec![0xB0, 25, 50],
                vec![0xB0, 26, 60],
                vec![0xF0, 0x00, 0x20, 0x6B, 0x01, 0xF7],
                vec![0xF0, 0x00, 0x20, 0x6B, 0x02, 0xF7],
            ]
        );
    }
}
"#;
    files.get_mut("src/lib.rs").unwrap().push_str(extra_test);

    r2r_core::run_tests_with_stubs(
        "midir_out_helpers_e2e",
        &files,
        "src/lib.rs",
        std::slice::from_ref(&stub),
    )
    .expect("emitted output transport helpers must pass end-to-end under -D warnings");
}
