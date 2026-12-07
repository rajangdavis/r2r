//! MIDI out for examples/bindings/midi.rb (`rust_file "midi.rs", as: :midi_rt`), with midir: CoreMIDI on macOS, WinMM on
//! Windows, ALSA on Linux. The app names an output port (`Midi.send_cc("Macrocosm", 1, 14, 72)`); the first send or
//! `connect` opens the port whose name is that, or else the first that contains it, and keeps the connection, one per
//! name. Effects run on the thread that runs the store (gpui's main thread), so the connections are thread-local.

use std::cell::RefCell;
use std::collections::HashMap;

use midir::{MidiOutput, MidiOutputConnection};

thread_local! {
    static PORTS: RefCell<HashMap<String, MidiOutputConnection>> = RefCell::new(HashMap::new());
}

fn open(name: &str) -> Option<MidiOutputConnection> {
    let out = MidiOutput::new("gpui_dsl").ok()?;
    let ports = out.ports();
    let names: Vec<String> = ports.iter().map(|p| out.port_name(p).unwrap_or_default()).collect();
    let i = names.iter().position(|n| n == name).or_else(|| names.iter().position(|n| n.contains(name)))?;
    out.connect(&ports[i], "gpui_dsl").ok()
}

/// The names of the output ports there are now, for a dropdown. When MIDI cannot be reached, or a port has no
/// readable name, it says so on stderr, so an empty list is told apart from a failure.
pub fn outputs() -> Vec<String> {
    let out = match MidiOutput::new("gpui_dsl") {
        Ok(out) => out,
        Err(e) => {
            eprintln!("midi: cannot reach MIDI: {e}");
            return Vec::new();
        }
    };
    let ports = out.ports();
    let names: Vec<String> = ports
        .iter()
        .filter_map(|p| out.port_name(p).map_err(|e| eprintln!("midi: a port has no name: {e}")).ok())
        .collect();
    if names.is_empty() {
        eprintln!("midi: no output ports (macOS lists them in Audio MIDI Setup, Window > Show MIDI Studio)");
    }
    names
}

/// Opens the port named `name` unless it is open already; true when it is open. An empty name opens nothing.
pub fn connect(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    PORTS.with(|p| {
        let mut p = p.borrow_mut();
        if p.contains_key(name) {
            return true;
        }
        match open(name) {
            Some(c) => {
                p.insert(name.to_string(), c);
                true
            }
            None => false,
        }
    })
}

/// Sends one message, opening the port first if need be. A port that cannot be opened or that fails a send is
/// reported on stderr and closed, so the next send tries again (a pedal plugged in later is found).
pub fn send(name: &str, bytes: &[u8]) {
    if name.is_empty() {
        return;
    }
    if !connect(name) {
        eprintln!("midi: no output port named {name:?}");
        return;
    }
    PORTS.with(|p| {
        let mut p = p.borrow_mut();
        if let Some(c) = p.get_mut(name) {
            if let Err(e) = c.send(bytes) {
                eprintln!("midi: sending to {name:?} failed: {e}");
                p.remove(name);
            }
        }
    });
}

/// A control change: status B0 + channel - 1 (channel 1 to 16), the CC number and its value, each held to 7 bits.
pub fn send_cc(name: &str, channel: i64, cc: i64, value: i64) {
    send(name, &[0xB0 | ((channel - 1) & 0x0F) as u8, (cc & 0x7F) as u8, (value & 0x7F) as u8]);
}

/// A message written as hex bytes separated by spaces ("F0 00 20 6B ... F7"), such as the pedal's sysex derive.
pub fn send_hex(name: &str, hex: &str) {
    match hex.split_whitespace().map(|b| u8::from_str_radix(b, 16)).collect::<Result<Vec<u8>, _>>() {
        Ok(bytes) => send(name, &bytes),
        Err(_) => eprintln!("midi: {hex:?} is not hex bytes separated by spaces"),
    }
}
