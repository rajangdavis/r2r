/// Reusable, `#![forbid(unsafe_code)]`, thread-safe MIDI output transport helpers
/// appended to the emitted `src/runtime.rs`.
pub const RUNTIME_OUT_BODY: &str = r#"
static SESSION_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static LAST_PACE: OnceLock<Mutex<HashMap<String, (std::time::Instant, Duration)>>> =
    OnceLock::new();
static RESOLVED_NAMES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static TX_QUEUE: OnceLock<Mutex<Option<std::sync::mpsc::Sender<TxCmd>>>> = OnceLock::new();

enum TxCmd {
    Send { query: String, bytes: Vec<u8> },
    Flush(std::sync::mpsc::Sender<()>),
}

fn last_pace() -> &'static Mutex<HashMap<String, (std::time::Instant, Duration)>> {
    LAST_PACE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn resolved_names() -> &'static Mutex<HashMap<String, String>> {
    RESOLVED_NAMES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Return `true` if `port_name` looks like a Bluetooth / BLE MIDI port.
pub fn is_bluetooth_port(port_name: &str) -> bool {
    let low = port_name.to_ascii_lowercase();
    low.contains("bluetooth")
        || low
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == "ble")
}

/// Compute inter-frame pacing delay in ms for `port_name` and `byte_len`.
pub fn frame_pace_ms(port_name: &str, byte_len: usize) -> u64 {
    if byte_len == 0 {
        return 0;
    }
    let bt = is_bluetooth_port(port_name);
    if byte_len <= 3 {
        if bt { 15 } else { 6 }
    } else if bt {
        (byte_len as u64).max(35)
    } else {
        (byte_len as u64 / 2).max(20)
    }
}

fn enqueue_quiet(query: &str, bytes: Vec<u8>) {
    let slot = TX_QUEUE.get_or_init(|| Mutex::new(None));
    let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_none() {
        let (tx, rx) = std::sync::mpsc::channel::<TxCmd>();
        thread::spawn(move || {
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    TxCmd::Send { query, bytes } => {
                        if let Err(e) = send_bytes(&query, &bytes) {
                            eprintln!("midi: {e}");
                        }
                    }
                    TxCmd::Flush(ack) => {
                        let _ = ack.send(());
                    }
                }
            }
        });
        *guard = Some(tx);
    }
    if let Some(tx) = guard.as_ref() {
        let _ = tx.send(TxCmd::Send {
            query: query.to_string(),
            bytes,
        });
    }
}

/// Wait for any queued asynchronous `send_*_quiet` messages to finish sending.
pub fn flush_quiet() {
    let Some(slot) = TX_QUEUE.get() else {
        return;
    };
    let tx = slot.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if let Some(tx) = tx {
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        if tx.send(TxCmd::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(5));
        }
    }
}

fn open_output_query(query: &str) -> Result<(String, MidiOutputConnection), String> {
    if query.trim().is_empty() {
        return Err("port name cannot be empty".to_string());
    }
    let effective = if let Some(spec) = find_port_spec(query) {
        if spec.dir == PortDir::Output {
            if spec.is_virtual {
                let vname = spec.virtual_name.unwrap_or(query);
                return create_virtual_output(vname).map(|conn| (vname.to_string(), conn));
            }
            spec.port_match.unwrap_or(query)
        } else {
            query
        }
    } else {
        query
    };
    let out = MidiOutput::new(CLIENT_NAME)
        .map_err(|e| format!("cannot initialize MIDI output: {e}"))?;
    let ports = out.ports();
    let names: Vec<String> = ports
        .iter()
        .map(|p| out.port_name(p).unwrap_or_default())
        .collect();
    let q_low = effective.to_ascii_lowercase();
    let idx = names
        .iter()
        .position(|n| n == effective)
        .or_else(|| names.iter().position(|n| n.to_ascii_lowercase() == q_low))
        .or_else(|| names.iter().position(|n| n.to_ascii_lowercase().contains(&q_low)))
        .ok_or_else(|| {
            if names.is_empty() {
                format!("no MIDI output port matching {query:?} (no MIDI ports found)")
            } else {
                format!(
                    "no MIDI output port matching {query:?}; available: {}",
                    names.join(", ")
                )
            }
        })?;
    let resolved = names[idx].clone();
    let conn = out
        .connect(&ports[idx], CLIENT_NAME)
        .map_err(|e| format!("failed to connect to MIDI port {resolved:?}: {e}"))?;
    Ok((resolved, conn))
}

/// Return available MIDI output port names (graceful empty `Vec` on error).
pub fn outputs() -> Vec<String> {
    let out = match MidiOutput::new(CLIENT_NAME) {
        Ok(out) => out,
        Err(e) => {
            eprintln!("midi: cannot initialize MIDI output: {e}");
            return Vec::new();
        }
    };
    out.ports()
        .iter()
        .filter_map(|p| out.port_name(p).ok())
        .collect()
}

/// Return newline-separated available MIDI output port names, `"(no MIDI output ports)"`,
/// or `"error: ..."`.
pub fn list_outputs() -> String {
    let out = match MidiOutput::new(CLIENT_NAME) {
        Ok(o) => o,
        Err(e) => return format!("error: cannot initialize MIDI output: {e}"),
    };
    let names: Vec<String> = out
        .ports()
        .iter()
        .filter_map(|p| out.port_name(p).ok())
        .collect();
    if names.is_empty() {
        "(no MIDI output ports)".to_string()
    } else {
        names.join("\n")
    }
}

/// Open and cache the MIDI output port matching `query` (exact -> case-insensitive exact ->
/// case-insensitive substring). Returns `false` on empty query or connection error.
pub fn connect(query: &str) -> bool {
    if query.trim().is_empty() {
        return false;
    }
    let mut map = out_cache().lock().unwrap_or_else(|p| p.into_inner());
    if map.contains_key(query) {
        return true;
    }
    match open_output_query(query) {
        Ok((resolved, conn)) => {
            let bt = is_bluetooth_port(&resolved);
            resolved_names()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(query.to_string(), resolved);
            if bt {
                last_pace().lock().unwrap_or_else(|p| p.into_inner()).insert(
                    query.to_string(),
                    (std::time::Instant::now(), Duration::from_millis(30)),
                );
            }
            map.insert(query.to_string(), conn);
            true
        }
        Err(_) => false,
    }
}

/// Flush queued quiet sends and drop cached MIDI output connections + pacing state.
pub fn reset() {
    flush_quiet();
    out_cache().lock().unwrap_or_else(|p| p.into_inner()).clear();
    last_pace().lock().unwrap_or_else(|p| p.into_inner()).clear();
    resolved_names().lock().unwrap_or_else(|p| p.into_inner()).clear();
}

/// Send raw bytes to a cached MIDI output port with BLE settle & per-port pacing.
pub fn send_bytes(query: &str, bytes: &[u8]) -> Result<usize, String> {
    if query.trim().is_empty() {
        return Err("port name cannot be empty".to_string());
    }
    let mut just_opened_bt = false;
    {
        let mut map = out_cache().lock().unwrap_or_else(|p| p.into_inner());
        if !map.contains_key(query) {
            let (resolved, conn) = open_output_query(query)?;
            just_opened_bt = is_bluetooth_port(&resolved);
            resolved_names()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(query.to_string(), resolved);
            map.insert(query.to_string(), conn);
        }
    }
    let mut settle = if just_opened_bt { Duration::from_millis(30) } else { Duration::ZERO };
    if let Some(&(at, win)) = last_pace().lock().unwrap_or_else(|p| p.into_inner()).get(query) {
        if let Some(rem) = win.checked_sub(at.elapsed()) {
            if rem > settle {
                settle = rem;
            }
        }
    }
    if !settle.is_zero() {
        thread::sleep(settle);
    }
    let res = {
        let mut map = out_cache().lock().unwrap_or_else(|p| p.into_inner());
        if !map.contains_key(query) {
            let (resolved, conn) = open_output_query(query)?;
            resolved_names()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(query.to_string(), resolved);
            map.insert(query.to_string(), conn);
        }
        let res = map
            .get_mut(query)
            .unwrap()
            .send(bytes)
            .map_err(|e| format!("send to {query:?} failed: {e}"));
        if res.is_err() {
            map.remove(query);
        }
        res
    };
    if let Err(e) = res {
        resolved_names()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(query);
        last_pace()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(query);
        return Err(e);
    }
    let pace_name = resolved_names()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(query)
        .cloned()
        .unwrap_or_else(|| query.to_string());
    let pace = Duration::from_millis(frame_pace_ms(&pace_name, bytes.len()));
    last_pace()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(query.to_string(), (std::time::Instant::now(), pace));
    Ok(bytes.len())
}

/// Decode hex bytes (whitespace ignored, even number of hex digits required).
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<char> = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return Err(format!("odd number of hex digits ({})", digits.len()));
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let hi = pair[0]
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex char {:?}", pair[0]))?;
        let lo = pair[1]
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex char {:?}", pair[1]))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// Validate and send a MIDI Control Change message (channel 1..=16, cc 0..=127, value 0..=127).
pub fn send_cc(query: &str, channel: i64, cc: i64, value: i64) -> String {
    if !(1..=16).contains(&channel) || !(0..=127).contains(&cc) || !(0..=127).contains(&value) {
        return format!(
            "error: invalid CC args (channel={channel} 1..16, cc={cc} 0..127, value={value} 0..127)"
        );
    }
    let msg = [0xB0 | ((channel - 1) as u8), cc as u8, value as u8];
    match send_bytes(query, &msg) {
        Ok(n) => format!("sent {n} bytes to {query:?} (CC ch={channel} cc={cc} val={value})"),
        Err(e) => format!("error: {e}"),
    }
}

/// Validate and send a MIDI Program Change message (channel 1..=16, program 0..=127).
pub fn send_pc(query: &str, channel: i64, program: i64) -> String {
    if !(1..=16).contains(&channel) || !(0..=127).contains(&program) {
        return format!(
            "error: invalid PC args (channel={channel} 1..16, program={program} 0..127)"
        );
    }
    let msg = [0xC0 | ((channel - 1) as u8), program as u8];
    match send_bytes(query, &msg) {
        Ok(n) => format!("sent {n} bytes to {query:?} (PC ch={channel} prog={program})"),
        Err(e) => format!("error: {e}"),
    }
}

/// Decode a hex string and send raw MIDI bytes.
pub fn send_hex(query: &str, hex: &str) -> String {
    let bytes = match decode_hex(hex) {
        Ok(b) if !b.is_empty() => b,
        Ok(_) => return "error: empty SysEx hex".to_string(),
        Err(e) => return format!("error: {e}"),
    };
    match send_bytes(query, &bytes) {
        Ok(n) => format!("sent {n} bytes to {query:?}"),
        Err(e) => format!("error: {e}"),
    }
}

/// Alias for `send_hex`: decode a SysEx hex string and send raw MIDI bytes.
pub fn send_sysex(query: &str, hex: &str) -> String {
    send_hex(query, hex)
}

/// Send a Control Change message for UI bindings: silent no-op if `query` is empty or
/// `channel` is outside `1..=16`; logs transport errors to stderr.
pub fn send_cc_quiet(query: &str, channel: i64, cc: i64, value: i64) {
    if query.trim().is_empty() || !(1..=16).contains(&channel) {
        return;
    }
    let msg = vec![
        0xB0 | (((channel - 1) & 0x0F) as u8),
        (cc & 0x7F) as u8,
        (value & 0x7F) as u8,
    ];
    enqueue_quiet(query, msg);
}

/// Queue a Program Change message on the paced TX worker: silent no-op if `query` is
/// empty or `channel` is outside `1..=16`; logs transport errors to stderr.
pub fn send_pc_quiet(query: &str, channel: i64, program: i64) {
    if query.trim().is_empty() || !(1..=16).contains(&channel) {
        return;
    }
    let msg = vec![
        0xC0 | (((channel - 1) & 0x0F) as u8),
        (program & 0x7F) as u8,
    ];
    enqueue_quiet(query, msg);
}

/// Decode and queue hex bytes on the paced TX worker: silent no-op if `query` is
/// empty; logs hex or transport errors to stderr.
pub fn send_hex_quiet(query: &str, hex: &str) {
    if query.trim().is_empty() {
        return;
    }
    let bytes = match decode_hex(hex) {
        Ok(b) if !b.is_empty() => b,
        Ok(_) => return,
        Err(e) => {
            eprintln!("midi: {hex:?}: {e}");
            return;
        }
    };
    enqueue_quiet(query, bytes);
}

/// Send newline-separated hex frames to `query` on a fresh connection, serializing
/// concurrent sessions and pacing frames by `delay_ms.clamp(0, 2000)` ms.
pub fn send_session(query: &str, frames: &str, delay_ms: i64) -> String {
    let parsed: Result<Vec<Vec<u8>>, String> = frames
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(decode_hex)
        .collect();
    let list = match parsed {
        Ok(v) if !v.is_empty() => v,
        Ok(_) => return "error: no frames to send".to_string(),
        Err(e) => return format!("error: {e}"),
    };
    let _guard = SESSION_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    flush_quiet();
    {
        let mut map = out_cache().lock().unwrap_or_else(|p| p.into_inner());
        map.remove(query);
    }
    resolved_names()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(query);
    last_pace()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(query);
    let (resolved, mut conn) = match open_output_query(query) {
        Ok(v) => v,
        Err(e) => return format!("error: {e}"),
    };
    if is_bluetooth_port(&resolved) {
        thread::sleep(Duration::from_millis(30));
    }
    let pause = Duration::from_millis(delay_ms.clamp(0, 2000) as u64);
    let mut total_bytes = 0usize;
    for (i, frame) in list.iter().enumerate() {
        if i > 0 && !pause.is_zero() {
            thread::sleep(pause);
        }
        if let Err(e) = conn.send(frame) {
            return format!("error: frame {} failed: {e}", i + 1);
        }
        total_bytes += frame.len();
    }
    if !pause.is_zero() {
        thread::sleep(pause);
    }
    format!(
        "sent {} frame(s) ({total_bytes} bytes) to {resolved:?}",
        list.len()
    )
}
"#;

/// Unit tests emitted into `src/runtime.rs` validating hex decoding and argument checks.
pub const RUNTIME_OUT_TESTS: &str = r#"
#[cfg(test)]
mod runtime_out_tests {
    use super::*;

    #[test]
    fn decode_hex_parses_spaced_and_compact() {
        assert_eq!(decode_hex("F0 00 20 7F f7").unwrap(), vec![0xF0, 0x00, 0x20, 0x7F, 0xF7]);
        assert_eq!(decode_hex("b00a7f").unwrap(), vec![0xB0, 0x0A, 0x7F]);
        assert!(decode_hex("   ").unwrap().is_empty());
        assert!(decode_hex("F0 1").unwrap_err().contains("odd number"));
        assert!(decode_hex("F0 GG").unwrap_err().contains("invalid hex char"));
    }

    #[test]
    fn send_cc_and_pc_validate_ranges() {
        assert!(send_cc("port", 0, 10, 64).starts_with("error: invalid CC args"));
        assert!(send_cc("port", 17, 10, 64).starts_with("error: invalid CC args"));
        assert!(send_cc("port", 1, -1, 64).starts_with("error: invalid CC args"));
        assert!(send_cc("port", 1, 128, 64).starts_with("error: invalid CC args"));
        assert!(send_cc("port", 1, 10, 128).starts_with("error: invalid CC args"));
        assert!(send_cc("", 1, 10, 64).starts_with("error: port name cannot be empty"));

        assert!(send_pc("port", 0, 5).starts_with("error: invalid PC args"));
        assert!(send_pc("port", 17, 5).starts_with("error: invalid PC args"));
        assert!(send_pc("port", 1, -1).starts_with("error: invalid PC args"));
        assert!(send_pc("port", 1, 128).starts_with("error: invalid PC args"));
        assert!(send_pc("", 1, 5).starts_with("error: port name cannot be empty"));
    }

    #[test]
    fn send_hex_sysex_and_session_validate_inputs() {
        assert_eq!(send_hex("port", "   "), "error: empty SysEx hex");
        assert_eq!(send_sysex("port", ""), "error: empty SysEx hex");
        assert!(send_hex("port", "F0 1").starts_with("error: odd number"));
        assert!(send_hex("", "F0 F7").starts_with("error: port name cannot be empty"));

        assert_eq!(send_session("port", "  \n\n ", 0), "error: no frames to send");
        assert!(send_session("port", "F0 ZZ F7", 0).starts_with("error: invalid hex char"));
        assert!(send_session("", "F0 F7", 0).starts_with("error: port name cannot be empty"));
    }

    #[test]
    fn connect_empty_and_quiet_helpers_are_safe() {
        assert!(!connect(""));
        assert!(!connect("   "));
        reset();
        send_cc_quiet("", 1, 10, 64);
        send_cc_quiet("port", 0, 10, 64);
        send_pc_quiet("", 1, 2);
        send_pc_quiet("port", 17, 2);
        send_hex_quiet("", "F0 F7");
        flush_quiet();
    }

    #[test]
    fn pacing_helpers_cover_wired_and_bluetooth_boundaries() {
        assert!(is_bluetooth_port("WIDI Master Bluetooth"));
        assert!(is_bluetooth_port("ble-midi"));
        assert!(is_bluetooth_port("WIDI BLE"));
        assert!(is_bluetooth_port("BLE_MIDI"));
        assert!(!is_bluetooth_port("Ableton Live"));
        assert!(!is_bluetooth_port("USB Cable"));
        assert!(!is_bluetooth_port("Alpha Synth"));
        assert!(!is_bluetooth_port(""));

        let cases = [
            (0, 0, 0),
            (1, 6, 15),
            (2, 6, 15),
            (3, 6, 15),
            (4, 20, 35),
            (16, 20, 35),
            (39, 20, 39),
            (100, 50, 100),
        ];
        for (len, wired, bt) in cases {
            assert_eq!(frame_pace_ms("Alpha Synth", len), wired, "wired len={len}");
            assert_eq!(frame_pace_ms("WIDI Bluetooth", len), bt, "bt len={len}");
        }
        flush_quiet();
    }
}
"#;
