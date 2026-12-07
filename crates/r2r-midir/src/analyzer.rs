use crate::ir::{parse_hex_bytes, LawAssertionKind, MidiIr, PortDir, RouteAction};
use r2r_core::diagnostic::Span;
use r2r_core::{CompileError, Diagnostic};
use std::collections::{HashMap, HashSet};

fn push_err(diags: &mut Vec<Diagnostic>, source: &str, span: Span, code: &str, msg: impl Into<String>) {
    diags.push(Diagnostic::at(source, span, code, msg));
}

fn check_channel(diags: &mut Vec<Diagnostic>, source: &str, span: Span, ch: i64, ctx: &str) {
    if !(1..=16).contains(&ch) {
        push_err(
            diags,
            source,
            span,
            "E-MIDI-CHANNEL",
            format!("{ctx}: MIDI channel {ch} is out of range (expected 1..=16)"),
        );
    }
}

fn check_u7(diags: &mut Vec<Diagnostic>, source: &str, span: Span, val: i64, ctx: &str) {
    if !(0..=127).contains(&val) {
        push_err(
            diags,
            source,
            span,
            "E-MIDI-U7",
            format!("{ctx}: value {val} is out of 7-bit MIDI range (expected 0..=127)"),
        );
    }
}

fn check_range(diags: &mut Vec<Diagnostic>, source: &str, span: Span, min: i64, max: i64, ctx: &str) {
    if min > max {
        push_err(
            diags,
            source,
            span,
            "E-MIDI-RANGE",
            format!("{ctx}: invalid range {min}..={max} (min > max)"),
        );
        return;
    }
    check_u7(diags, source, span, min, &format!("{ctx} range min"));
    check_u7(diags, source, span, max, &format!("{ctx} range max"));
}

/// Parse and strictly validate a SysEx hex string (`F0 .. F7` with 7-bit interior bytes).
pub fn validate_sysex_hex(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = parse_hex_bytes(hex)?;
    if bytes.len() < 2 {
        return Err(format!("SysEx message must be at least 2 bytes (got {})", bytes.len()));
    }
    if bytes[0] != 0xF0 {
        return Err(format!("SysEx must start with 0xF0 (got 0x{:02X})", bytes[0]));
    }
    let last = *bytes.last().unwrap();
    if last != 0xF7 {
        return Err(format!("SysEx must end with 0xF7 (got 0x{last:02X})"));
    }
    for (idx, &b) in bytes[1..bytes.len() - 1].iter().enumerate() {
        if b > 0x7F {
            return Err(format!(
                "SysEx interior byte at index {} is 0x{b:02X} (must be 7-bit <= 0x7F)",
                idx + 1
            ));
        }
    }
    Ok(bytes)
}

fn check_port_ref(
    diags: &mut Vec<Diagnostic>,
    source: &str,
    ports: &HashMap<String, PortDir>,
    port_name: &str,
    expected: PortDir,
    span: Span,
    ctx: &str,
) {
    match ports.get(port_name) {
        None => push_err(
            diags,
            source,
            span,
            "E-MIDI-PORT",
            format!("{ctx}: unknown port `{port_name}`"),
        ),
        Some(&actual) if actual != expected => push_err(
            diags,
            source,
            span,
            "E-MIDI-PORT",
            format!(
                "{ctx}: port `{port_name}` is an `{}` port, expected an `{}` port",
                actual.as_str(),
                expected.as_str()
            ),
        ),
        Some(_) => {}
    }
}

/// Semantically validate a [`MidiIr`] and populate parsed byte payloads on SysExes and laws.
pub fn analyze(ir: &mut MidiIr) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    let source = ir.source.clone();

    // 1. Validate ports
    let mut port_dirs: HashMap<String, PortDir> = HashMap::new();
    for port in &ir.ports {
        if port.name.trim().is_empty() {
            push_err(&mut diags, &source, port.span, "E-MIDI-PORT", "port name cannot be empty");
            continue;
        }
        if port_dirs.contains_key(&port.name) {
            push_err(
                &mut diags,
                &source,
                port.span,
                "E-MIDI-PORT",
                format!("duplicate port name `{}`", port.name),
            );
        } else {
            port_dirs.insert(port.name.clone(), port.dir);
        }

        if port.is_virtual {
            let valid_vname = port
                .virtual_name
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !valid_vname {
                push_err(
                    &mut diags,
                    &source,
                    port.span,
                    "E-MIDI-PORT",
                    format!(
                        "virtual port `{}` requires a non-empty `name: \"...\"`",
                        port.name
                    ),
                );
            }
        } else {
            let valid_match = port
                .port_match
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !valid_match {
                push_err(
                    &mut diags,
                    &source,
                    port.span,
                    "E-MIDI-PORT",
                    format!(
                        "physical port `{}` requires a non-empty `match: \"...\"`",
                        port.name
                    ),
                );
            }
        }
    }

    // 2. Validate devices & collect symbol lookup tables
    let mut seen_devices: HashSet<String> = HashSet::new();
    let mut device_ccs: HashMap<String, HashMap<String, (i64, i64)>> = HashMap::new();
    let mut device_pcs: HashMap<String, HashMap<String, (i64, i64)>> = HashMap::new();
    let mut device_sysexes: HashMap<String, HashSet<String>> = HashMap::new();
    let mut sysex_ref_counts: HashMap<String, usize> = HashMap::new();
    let mut qualified_sysexes: HashSet<String> = HashSet::new();

    for dev in &mut ir.devices {
        if dev.name.trim().is_empty() {
            push_err(&mut diags, &source, dev.span, "E-MIDI-DEVICE", "device name cannot be empty");
        } else if !seen_devices.insert(dev.name.clone()) {
            push_err(
                &mut diags,
                &source,
                dev.span,
                "E-MIDI-DEVICE",
                format!("duplicate device name `{}`", dev.name),
            );
        }

        check_port_ref(
            &mut diags,
            &source,
            &port_dirs,
            &dev.port,
            PortDir::Output,
            dev.span,
            &format!("device `{}`", dev.name),
        );
        check_channel(
            &mut diags,
            &source,
            dev.span,
            dev.channel,
            &format!("device `{}`", dev.name),
        );

        let mut ctrl_names = HashSet::new();
        let mut cc_names = HashMap::new();
        for cc in &dev.ccs {
            if cc_names.contains_key(&cc.name) {
                push_err(
                    &mut diags,
                    &source,
                    cc.span,
                    "E-MIDI-DEVICE",
                    format!("duplicate CC `{}` on device `{}`", cc.name, dev.name),
                );
            } else {
                ctrl_names.insert(cc.name.clone());
                cc_names.insert(cc.name.clone(), (cc.min, cc.max));
            }
            check_u7(
                &mut diags,
                &source,
                cc.span,
                cc.number,
                &format!("device `{}` cc `{}` number", dev.name, cc.name),
            );
            check_range(
                &mut diags,
                &source,
                cc.span,
                cc.min,
                cc.max,
                &format!("device `{}` cc `{}`", dev.name, cc.name),
            );
        }
        device_ccs.insert(dev.name.clone(), cc_names);

        let mut pc_names = HashMap::new();
        for pc in &dev.pcs {
            if !ctrl_names.insert(pc.name.clone()) {
                push_err(
                    &mut diags,
                    &source,
                    pc.span,
                    "E-MIDI-DEVICE",
                    format!("duplicate control `{}` on device `{}`", pc.name, dev.name),
                );
            } else {
                pc_names.insert(pc.name.clone(), (pc.min, pc.max));
            }
            check_range(
                &mut diags,
                &source,
                pc.span,
                pc.min,
                pc.max,
                &format!("device `{}` pc `{}`", dev.name, pc.name),
            );
        }
        device_pcs.insert(dev.name.clone(), pc_names);

        let mut sx_names = HashSet::new();
        for sx in &mut dev.sysexes {
            if !ctrl_names.insert(sx.name.clone()) || !sx_names.insert(sx.name.clone()) {
                push_err(
                    &mut diags,
                    &source,
                    sx.span,
                    "E-MIDI-DEVICE",
                    format!("duplicate control `{}` on device `{}`", sx.name, dev.name),
                );
            } else {
                *sysex_ref_counts.entry(sx.name.clone()).or_insert(0) += 1;
                qualified_sysexes.insert(format!("{}.{}", dev.name, sx.name));
            }
            match validate_sysex_hex(&sx.hex) {
                Ok(bytes) => sx.bytes = bytes,
                Err(reason) => push_err(
                    &mut diags,
                    &source,
                    sx.span,
                    "E-MIDI-SYSEX",
                    format!("device `{}` sysex `{}`: {reason}", dev.name, sx.name),
                ),
            }
        }
        device_sysexes.insert(dev.name.clone(), sx_names);
    }

    // 3. Validate routes
    for route in &ir.routes {
        let ctx = format!("route `on :{}`", route.event.as_str());
        check_port_ref(&mut diags, &source, &port_dirs, &route.from, PortDir::Input, route.span, &ctx);
        if let Some(ch) = route.channel {
            check_channel(&mut diags, &source, route.span, ch, &ctx);
        }
        if let Some(cc) = route.cc {
            check_u7(&mut diags, &source, route.span, cc, &format!("{ctx} cc filter"));
        }
        for action in &route.actions {
            match action {
                RouteAction::SendCc { port, channel, cc, value } => {
                    check_port_ref(&mut diags, &source, &port_dirs, port, PortDir::Output, route.span, "send_cc");
                    if let Some(ch) = channel {
                        check_channel(&mut diags, &source, route.span, *ch, "send_cc");
                    }
                    if let Some(c) = cc {
                        check_u7(&mut diags, &source, route.span, *c, "send_cc cc");
                    }
                    if let Some(v) = value {
                        check_u7(&mut diags, &source, route.span, *v, "send_cc value");
                    }
                }
                RouteAction::SendPc { port, channel, program } => {
                    check_port_ref(&mut diags, &source, &port_dirs, port, PortDir::Output, route.span, "send_pc");
                    if let Some(ch) = channel {
                        check_channel(&mut diags, &source, route.span, *ch, "send_pc");
                    }
                    if let Some(p) = program {
                        check_u7(&mut diags, &source, route.span, *p, "send_pc program");
                    }
                }
                RouteAction::SendSysex { port, sysex_ref, hex } => {
                    check_port_ref(&mut diags, &source, &port_dirs, port, PortDir::Output, route.span, "send_sysex");
                    match (hex.as_deref(), sysex_ref.as_deref()) {
                        (Some(h), None) => {
                            if let Err(reason) = validate_sysex_hex(h) {
                                push_err(
                                    &mut diags,
                                    &source,
                                    route.span,
                                    "E-MIDI-SYSEX",
                                    format!("send_sysex: {reason}"),
                                );
                            }
                        }
                        (None, Some(r)) => {
                            let resolved = qualified_sysexes.contains(r)
                                || sysex_ref_counts.get(r).copied() == Some(1);
                            if !resolved {
                                push_err(
                                    &mut diags,
                                    &source,
                                    route.span,
                                    "E-MIDI-SYSEX",
                                    format!(
                                        "send_sysex: unknown or ambiguous SysEx preset `{r}`"
                                    ),
                                );
                            }
                        }
                        _ => push_err(
                            &mut diags,
                            &source,
                            route.span,
                            "E-MIDI-SYSEX",
                            "send_sysex requires exactly one of `hex:` or `preset:`",
                        ),
                    }
                }
                RouteAction::Forward { port } => {
                    check_port_ref(&mut diags, &source, &port_dirs, port, PortDir::Output, route.span, "forward");
                }
                RouteAction::Log { .. } => {}
            }
        }
    }

    // 4. Validate analyses
    let mut seen_analyses: HashSet<String> = HashSet::new();
    for an in &ir.analyses {
        if an.name.trim().is_empty() {
            push_err(&mut diags, &source, an.span, "E-MIDI-ANALYZE", "analysis name cannot be empty");
        } else if !seen_analyses.insert(an.name.clone()) {
            push_err(
                &mut diags,
                &source,
                an.span,
                "E-MIDI-ANALYZE",
                format!("duplicate analysis name `{}`", an.name),
            );
        }
        check_port_ref(
            &mut diags,
            &source,
            &port_dirs,
            &an.from,
            PortDir::Input,
            an.span,
            &format!("analyze `{}`", an.name),
        );
        if let Some(ms) = an.decay_ms {
            if ms <= 0 {
                push_err(
                    &mut diags,
                    &source,
                    an.span,
                    "E-MIDI-ANALYZE",
                    format!("analyze `{}`: `decay_ms` must be > 0 (got {ms})", an.name),
                );
            }
        }
    }

    // 5. Validate laws
    let mut seen_laws: HashSet<String> = HashSet::new();
    for law in &mut ir.laws {
        if law.name.trim().is_empty() {
            push_err(&mut diags, &source, law.span, "E-MIDI-LAW", "law name cannot be empty");
        } else if !seen_laws.insert(law.name.clone()) {
            push_err(
                &mut diags,
                &source,
                law.span,
                "E-MIDI-LAW",
                format!("duplicate law name `{}`", law.name),
            );
        }
        if law.assertions.is_empty() {
            push_err(
                &mut diags,
                &source,
                law.span,
                "E-MIDI-LAW",
                format!("law `{}` must contain at least one assertion", law.name),
            );
            continue;
        }
        for assertion in &mut law.assertions {
            match parse_hex_bytes(&assertion.expect_hex) {
                Ok(bytes) => assertion.expect_bytes = bytes,
                Err(reason) => push_err(
                    &mut diags,
                    &source,
                    assertion.span,
                    "E-MIDI-LAW",
                    format!("law `{}`: invalid expected `bytes:` hex ({reason})", law.name),
                ),
            }
            match &assertion.kind {
                LawAssertionKind::Cc { device, cc, value } => {
                    match device_ccs.get(device).and_then(|m| m.get(cc)) {
                        None => push_err(
                            &mut diags,
                            &source,
                            assertion.span,
                            "E-MIDI-LAW",
                            format!(
                                "law `{}`: unknown CC `{cc}` on device `{device}`",
                                law.name
                            ),
                        ),
                        Some(&(min, max)) => {
                            if *value < min || *value > max {
                                push_err(
                                    &mut diags,
                                    &source,
                                    assertion.span,
                                    "E-MIDI-LAW",
                                    format!(
                                        "law `{}`: value {value} outside declared CC range {min}..={max}",
                                        law.name
                                    ),
                                );
                            }
                        }
                    }
                }
                LawAssertionKind::Pc { device, pc, value } => {
                    match device_pcs.get(device).and_then(|m| m.get(pc)) {
                        None => push_err(
                            &mut diags,
                            &source,
                            assertion.span,
                            "E-MIDI-LAW",
                            format!(
                                "law `{}`: unknown PC `{pc}` on device `{device}`",
                                law.name
                            ),
                        ),
                        Some(&(min, max)) => {
                            if *value < min || *value > max {
                                push_err(
                                    &mut diags,
                                    &source,
                                    assertion.span,
                                    "E-MIDI-LAW",
                                    format!(
                                        "law `{}`: value {value} outside declared PC range {min}..={max}",
                                        law.name
                                    ),
                                );
                            }
                        }
                    }
                }
                LawAssertionKind::Sysex { device, sysex } => {
                    let exists = device_sysexes
                        .get(device)
                        .is_some_and(|set| set.contains(sysex));
                    if !exists {
                        push_err(
                            &mut diags,
                            &source,
                            assertion.span,
                            "E-MIDI-LAW",
                            format!(
                                "law `{}`: unknown SysEx `{sysex}` on device `{device}`",
                                law.name
                            ),
                        );
                    }
                }
            }
        }
        if let Some(first) = law.assertions.first() {
            law.expect_bytes = first.expect_bytes.clone();
        }
    }

    if diags.is_empty() {
        Ok(())
    } else {
        Err(CompileError::from_diagnostics(diags))
    }
}
