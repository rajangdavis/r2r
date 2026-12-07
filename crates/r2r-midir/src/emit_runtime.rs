use crate::emit::crate_ident;
use crate::ir::{MidiIr, PortDir};
use std::fmt::Write as _;

/// Emit `src/analysis.rs` with zero-dep `#[repr(C)] MidiAnalysisFrame` and `HarmonyTracker`.
pub fn emit_analysis_rs(ir: &MidiIr) -> String {
    let mut s = String::from(ANALYSIS_BODY);
    s.push_str("\n#[derive(Debug, Clone, Copy)]\npub struct AnalysisSpec {\n    pub name: &'static str,\n    pub from: &'static str,\n    pub mode: &'static str,\n    pub decay_ms: Option<i64>,\n}\n\npub const ANALYSIS_SPECS: &[AnalysisSpec] = &[\n");
    for an in &ir.analyses {
        let decay = match an.decay_ms {
            Some(ms) => format!("Some({ms})"),
            None => "None".to_string(),
        };
        let _ = writeln!(
            s,
            "    AnalysisSpec {{ name: {:?}, from: {:?}, mode: {:?}, decay_ms: {decay} }},",
            an.name,
            an.from,
            an.mode.as_str()
        );
    }
    s.push_str("];\n");
    s.push_str(ANALYSIS_TESTS);
    s
}

/// Emit `src/runtime.rs` backed by `midir = "0.10"` with port cache, matching, and Unix virtual ports.
pub fn emit_runtime_rs(ir: &MidiIr) -> String {
    let client = crate_ident(ir);
    let ignore_expr = ir.ignore.midir_expr();
    let mut s = String::new();
    let _ = writeln!(s, "use std::collections::HashMap;");
    let _ = writeln!(s, "use std::sync::{{Mutex, OnceLock}};");
    let _ = writeln!(s, "use std::thread;");
    let _ = writeln!(s, "use std::time::Duration;\n");
    let _ = writeln!(s, "use midir::{{MidiIO, MidiInput, MidiInputConnection, MidiOutput, MidiOutputConnection}};");
    let _ = writeln!(s, "#[cfg(unix)]\nuse midir::os::unix::{{VirtualInput, VirtualOutput}};\n");
    let _ = writeln!(s, "use super::protocol::{{dispatch_incoming, MidiTransport}};\n");
    let _ = writeln!(s, "pub const CLIENT_NAME: &str = {client:?};\n");
    s.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum PortDir { Input, Output }\n\n");
    s.push_str("#[derive(Debug, Clone, Copy)]\npub struct PortSpec {\n    pub name: &'static str,\n    pub dir: PortDir,\n    pub port_match: Option<&'static str>,\n    pub is_virtual: bool,\n    pub virtual_name: Option<&'static str>,\n}\n\npub const PORT_TABLE: &[PortSpec] = &[\n");
    for p in &ir.ports {
        let dir = match p.dir {
            PortDir::Input => "PortDir::Input",
            PortDir::Output => "PortDir::Output",
        };
        let pm = match &p.port_match {
            Some(m) => format!("Some({m:?})"),
            None => "None".to_string(),
        };
        let vn = match &p.virtual_name {
            Some(v) => format!("Some({v:?})"),
            None => "None".to_string(),
        };
        let _ = writeln!(
            s,
            "    PortSpec {{ name: {:?}, dir: {dir}, port_match: {pm}, is_virtual: {}, virtual_name: {vn} }},",
            p.name, p.is_virtual
        );
    }
    s.push_str("];\n");
    s.push_str(&RUNTIME_BODY.replace("__IGNORE_EXPR__", ignore_expr));
    s.push_str(crate::emit_runtime_out::RUNTIME_OUT_BODY);
    s.push_str(crate::emit_runtime_out::RUNTIME_OUT_TESTS);
    s
}

/// Emit minimal `src/main.rs` CLI entrypoint (`--list-ports` / live runner).
pub fn emit_main_rs(ir: &MidiIr) -> String {
    let crate_id = crate_ident(ir);
    format!(
        r#"#![forbid(unsafe_code)]

use std::io::{{self, BufRead}};
use {crate_id}::runtime::{{list_ports, start_input_listener, PortDir, PORT_TABLE}};

fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--list-ports") {{
        match list_ports() {{
            Ok((inputs, outputs)) => {{
                println!("MIDI Inputs:");
                for name in inputs {{
                    println!("  - {{name}}");
                }}
                println!("MIDI Outputs:");
                for name in outputs {{
                    println!("  - {{name}}");
                }}
            }}
            Err(e) => {{
                eprintln!("error: {{e}}");
                std::process::exit(1);
            }}
        }}
        return;
    }}

    let mut conns = Vec::new();
    for spec in PORT_TABLE.iter().filter(|p| p.dir == PortDir::Input) {{
        match start_input_listener(spec.name) {{
            Ok(conn) => conns.push(conn),
            Err(e) => {{
                eprintln!("failed to open input port {{}}: {{e}}", spec.name);
                std::process::exit(1);
            }}
        }}
    }}
    println!("listening on {{}} MIDI input port(s); press Enter to quit...", conns.len());
    let mut line = String::new();
    let _ = io::stdin().lock().read_line(&mut line);
    drop(conns);
}}
"#
    )
}

const ANALYSIS_BODY: &str = r#"use std::f32::consts::TAU;
use super::protocol::MidiMessage;

/// Zero-dependency C-ABI harmonic analysis frame (12-bit pitch-class mask, 12-bin chroma,
/// and 6 non-DC harmonics on Z/12Z).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MidiAnalysisFrame {
    pub pitch_class_mask: u16,
    pub active_count: u16,
    pub chroma: [f32; 12],
    pub dft_re: [f32; 6],
    pub dft_im: [f32; 6],
}

impl Default for MidiAnalysisFrame {
    fn default() -> Self {
        Self {
            pitch_class_mask: 0,
            active_count: 0,
            chroma: [0.0; 12],
            dft_re: [0.0; 6],
            dft_im: [0.0; 6],
        }
    }
}

/// Count shared active pitch classes between two 12-bit pitch-class masks.
pub fn bitmask_overlap(a: u16, b: u16) -> u32 {
    (a & b).count_ones()
}

/// Real-time active note tracker computing pitch-class bitmask, chroma vector, and Z/12Z DFT.
#[derive(Debug, Clone)]
pub struct HarmonyTracker {
    velocities: [u8; 128],
    frame: MidiAnalysisFrame,
}

impl Default for HarmonyTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl HarmonyTracker {
    pub fn new() -> Self {
        Self {
            velocities: [0; 128],
            frame: MidiAnalysisFrame::default(),
        }
    }

    pub fn reset(&mut self) {
        self.velocities = [0; 128];
        self.frame = MidiAnalysisFrame::default();
    }

    pub fn on_note_on(&mut self, note: u8, velocity: u8) {
        if velocity == 0 {
            self.on_note_off(note);
            return;
        }
        let idx = (note & 0x7F) as usize;
        self.velocities[idx] = velocity & 0x7F;
        self.recompute();
    }

    pub fn on_note_off(&mut self, note: u8) {
        let idx = (note & 0x7F) as usize;
        self.velocities[idx] = 0;
        self.recompute();
    }

    pub fn apply_message(&mut self, msg: &MidiMessage) {
        match *msg {
            MidiMessage::NoteOn { note, velocity, .. } => self.on_note_on(note.get(), velocity.get()),
            MidiMessage::NoteOff { note, .. } => self.on_note_off(note.get()),
            _ => {}
        }
    }

    pub fn frame(&self) -> MidiAnalysisFrame {
        self.frame
    }

    pub fn dft_magnitudes(&self) -> [f32; 6] {
        let mut mags = [0.0f32; 6];
        for i in 0..6 {
            let re = self.frame.dft_re[i];
            let im = self.frame.dft_im[i];
            mags[i] = (re * re + im * im).sqrt();
        }
        mags
    }

    fn recompute(&mut self) {
        let mut mask = 0u16;
        let mut count = 0u16;
        let mut chroma = [0.0f32; 12];
        for (note, &vel) in self.velocities.iter().enumerate() {
            if vel > 0 {
                let pc = note % 12;
                mask |= 1u16 << pc;
                count += 1;
                chroma[pc] += (vel as f32) / 127.0;
            }
        }
        let mut dft_re = [0.0f32; 6];
        let mut dft_im = [0.0f32; 6];
        for k in 1..=6usize {
            let mut re = 0.0f32;
            let mut im = 0.0f32;
            for (pc, &val) in chroma.iter().enumerate() {
                if val != 0.0 {
                    let angle = TAU * ((k * pc) as f32) / 12.0;
                    re += val * angle.cos();
                    im -= val * angle.sin();
                }
            }
            dft_re[k - 1] = re;
            dft_im[k - 1] = im;
        }
        self.frame = MidiAnalysisFrame {
            pitch_class_mask: mask,
            active_count: count,
            chroma,
            dft_re,
            dft_im,
        };
    }
}
"#;

const ANALYSIS_TESTS: &str = r#"
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_major_triad_bitmask() {
        let mut tracker = HarmonyTracker::new();
        for note in [60u8, 64, 67] {
            tracker.on_note_on(note, 100);
        }
        let f = tracker.frame();
        assert_eq!(f.pitch_class_mask, 0b0000_1001_0001);
        assert_eq!(f.active_count, 3);
        assert_eq!(bitmask_overlap(f.pitch_class_mask, 0x091), 3);
    }

    #[test]
    fn c_major_scale_peaks_at_k5() {
        let mut tracker = HarmonyTracker::new();
        for note in [60u8, 62, 64, 65, 67, 69, 71] {
            tracker.on_note_on(note, 127);
        }
        let mags = tracker.dft_magnitudes();
        let k5 = mags[4];
        for (idx, &m) in mags.iter().enumerate() {
            if idx != 4 {
                assert!(k5 > m, "expected k=5 ({k5}) > k={} ({m})", idx + 1);
            }
        }
    }
}
"#;

const RUNTIME_BODY: &str = r#"
static OUT_PORTS: OnceLock<Mutex<HashMap<String, MidiOutputConnection>>> = OnceLock::new();

fn out_cache() -> &'static Mutex<HashMap<String, MidiOutputConnection>> {
    OUT_PORTS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn find_port_spec(name: &str) -> Option<&'static PortSpec> {
    PORT_TABLE.iter().find(|p| p.name == name)
}

/// Match a single MIDI port by exact name, case-insensitive exact name, or unique
/// case-insensitive substring. Errors clearly when 0 or >1 ports match.
pub fn select_port<T: MidiIO>(midi_io: &T, query: &str, role: &str) -> Result<(T::Port, String), String> {
    let ports = midi_io.ports();
    let named: Vec<(usize, String)> = ports
        .iter()
        .enumerate()
        .map(|(i, p)| (i, midi_io.port_name(p).unwrap_or_default()))
        .collect();

    if let Some((i, name)) = named.iter().find(|(_, n)| n == query) {
        return Ok((ports[*i].clone(), name.clone()));
    }
    let q_low = query.to_ascii_lowercase();
    if let Some((i, name)) = named.iter().find(|(_, n)| n.to_ascii_lowercase() == q_low) {
        return Ok((ports[*i].clone(), name.clone()));
    }
    let matches: Vec<(usize, String)> = named
        .iter()
        .filter(|(_, n)| n.to_ascii_lowercase().contains(&q_low))
        .cloned()
        .collect();

    match matches.len() {
        1 => {
            let (i, name) = &matches[0];
            Ok((ports[*i].clone(), name.clone()))
        }
        0 => {
            let avail: Vec<String> = named.iter().map(|(_, n)| format!("  - {n}")).collect();
            let list = if avail.is_empty() { "  (none)".to_string() } else { avail.join("\n") };
            Err(format!("no {role} port matching {query:?}. Available ports:\n{list}"))
        }
        _ => {
            let found: Vec<String> = matches.iter().map(|(_, n)| format!("  - {n}")).collect();
            Err(format!("ambiguous {role} port query {query:?}; matched:\n{}", found.join("\n")))
        }
    }
}

/// List available MIDI input and output port names.
pub fn list_ports() -> Result<(Vec<String>, Vec<String>), String> {
    let midi_in = MidiInput::new(CLIENT_NAME).map_err(|e| format!("failed to init MIDI input: {e}"))?;
    let midi_out = MidiOutput::new(CLIENT_NAME).map_err(|e| format!("failed to init MIDI output: {e}"))?;
    let inputs = midi_in.ports().iter().filter_map(|p| midi_in.port_name(p).ok()).collect();
    let outputs = midi_out.ports().iter().filter_map(|p| midi_out.port_name(p).ok()).collect();
    Ok((inputs, outputs))
}

#[cfg(unix)]
pub fn create_virtual_output(name: &str) -> Result<MidiOutputConnection, String> {
    let out = MidiOutput::new(CLIENT_NAME).map_err(|e| format!("failed to init MIDI output: {e}"))?;
    out.create_virtual(name).map_err(|e| format!("failed to create virtual output {name:?}: {e}"))
}

#[cfg(not(unix))]
pub fn create_virtual_output(_name: &str) -> Result<MidiOutputConnection, String> {
    Err("virtual MIDI ports require Unix (CoreMIDI/ALSA)".to_string())
}

#[cfg(unix)]
pub fn create_virtual_input<F>(name: &str, callback: F) -> Result<MidiInputConnection<()>, String>
where
    F: FnMut(u64, &[u8], &mut ()) + Send + 'static,
{
    let mut midi_in = MidiInput::new(CLIENT_NAME).map_err(|e| format!("failed to init MIDI input: {e}"))?;
    midi_in.ignore(__IGNORE_EXPR__);
    midi_in
        .create_virtual(name, callback, ())
        .map_err(|e| format!("failed to create virtual input {name:?}: {e}"))
}

#[cfg(not(unix))]
pub fn create_virtual_input<F>(_name: &str, _callback: F) -> Result<MidiInputConnection<()>, String>
where
    F: FnMut(u64, &[u8], &mut ()) + Send + 'static,
{
    Err("virtual MIDI ports require Unix (CoreMIDI/ALSA)".to_string())
}

fn open_output_connection(port_name: &str) -> Result<MidiOutputConnection, String> {
    if let Some(spec) = find_port_spec(port_name) {
        if spec.is_virtual {
            let vname = spec.virtual_name.unwrap_or(port_name);
            return create_virtual_output(vname);
        }
        let query = spec.port_match.unwrap_or(port_name);
        let out = MidiOutput::new(CLIENT_NAME).map_err(|e| format!("failed to init MIDI output: {e}"))?;
        let (port, resolved) = select_port(&out, query, "MIDI output")?;
        return out
            .connect(&port, CLIENT_NAME)
            .map_err(|e| format!("failed to connect MIDI output {resolved:?}: {e}"));
    }
    let out = MidiOutput::new(CLIENT_NAME).map_err(|e| format!("failed to init MIDI output: {e}"))?;
    let (port, resolved) = select_port(&out, port_name, "MIDI output")?;
    out.connect(&port, CLIENT_NAME)
        .map_err(|e| format!("failed to connect MIDI output {resolved:?}: {e}"))
}

/// Live `midir` transport backed by a thread-safe cached output port map.
#[derive(Debug, Default)]
pub struct LiveTransport;

impl MidiTransport for LiveTransport {
    fn send(&mut self, port: &str, bytes: &[u8]) -> Result<(), String> {
        let mut map = out_cache().lock().unwrap_or_else(|p| p.into_inner());
        if !map.contains_key(port) {
            let conn = open_output_connection(port)?;
            map.insert(port.to_string(), conn);
        }
        let res = map
            .get_mut(port)
            .unwrap()
            .send(bytes)
            .map_err(|e| format!("MIDI send to {port:?} failed: {e}"));
        if res.is_err() {
            map.remove(port);
        }
        res
    }

    fn log(&mut self, msg: &str) {
        eprintln!("[midi] {msg}");
    }
}

/// Start listening on a declared input port and dispatch incoming bytes through routes.
pub fn start_input_listener(port_name: &str) -> Result<MidiInputConnection<()>, String> {
    let spec = find_port_spec(port_name)
        .ok_or_else(|| format!("unknown declared input port {port_name:?}"))?;
    if spec.dir != PortDir::Input {
        return Err(format!("port {port_name:?} is declared as output, not input"));
    }
    let logical_port = spec.name;
    let callback = move |_ts: u64, bytes: &[u8], _: &mut ()| {
        let mut transport = LiveTransport;
        let _ = dispatch_incoming(logical_port, bytes, &mut transport);
    };
    if spec.is_virtual {
        let vname = spec.virtual_name.unwrap_or(port_name);
        return create_virtual_input(vname, callback);
    }
    let query = spec.port_match.unwrap_or(port_name);
    let mut midi_in = MidiInput::new(CLIENT_NAME).map_err(|e| format!("failed to init MIDI input: {e}"))?;
    midi_in.ignore(__IGNORE_EXPR__);
    let (port, resolved) = select_port(&midi_in, query, "MIDI input")?;
    midi_in
        .connect(&port, CLIENT_NAME, callback, ())
        .map_err(|e| format!("failed to connect MIDI input {resolved:?}: {e}"))
}
"#;
