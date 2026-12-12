use crate::manifest::BuildManifest;
use crate::reflect::Effect;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Least-privilege Linux sandboxing artifacts synthesized from static effect sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxArtifacts {
    pub systemd_unit: String,
    pub seccomp_json: String,
    pub wasi_capabilities_json: String,
    pub summary: String,
}

#[derive(Serialize)]
struct WasiCapabilitiesProfile {
    schema: &'static str,
    unit: String,
    default_deny: bool,
    allowed_imports: Vec<&'static str>,
    denied_capabilities: Vec<&'static str>,
}

fn build_wasi_capabilities(safe_unit: &str, eff_set: &BTreeSet<Effect>) -> WasiCapabilitiesProfile {
    let mut allowed = vec!["wasi:io/streams@0.2.0", "wasi:io/error@0.2.0"];
    let mut denied = Vec::new();
    if eff_set.contains(&Effect::Io) || eff_set.contains(&Effect::DbRead) || eff_set.contains(&Effect::DbWrite) {
        allowed.push("wasi:filesystem/types@0.2.0");
        allowed.push("wasi:filesystem/preopens@0.2.0");
    } else {
        denied.push("wasi:filesystem");
    }
    if eff_set.contains(&Effect::Net) || eff_set.contains(&Effect::Elicit) {
        allowed.push("wasi:sockets/tcp@0.2.0");
        allowed.push("wasi:http/outgoing-handler@0.2.0");
    } else {
        denied.push("wasi:sockets");
        denied.push("wasi:http");
    }
    if eff_set.contains(&Effect::Clock) {
        allowed.push("wasi:clocks/wall-clock@0.2.0");
        allowed.push("wasi:clocks/monotonic-clock@0.2.0");
    } else {
        denied.push("wasi:clocks");
    }
    if eff_set.contains(&Effect::Crypto) {
        allowed.push("wasi:random/random@0.2.0");
    } else {
        denied.push("wasi:random");
    }
    if eff_set.contains(&Effect::Extern) {
        allowed.push("wasi:cli/environment@0.2.0");
    } else {
        denied.push("wasi:cli/environment");
    }
    if eff_set.contains(&Effect::Proc) {
        allowed.push("proc:spawn");
    } else {
        denied.push("proc");
    }
    WasiCapabilitiesProfile {
        schema: "r2r.wasi.capabilities.v1",
        unit: safe_unit.to_string(),
        default_deny: true,
        allowed_imports: allowed,
        denied_capabilities: denied,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OciSeccompProfile {
    default_action: &'static str,
    architectures: Vec<&'static str>,
    syscalls: Vec<OciSeccompSyscall>,
}

#[derive(Serialize)]
struct OciSeccompSyscall {
    names: Vec<&'static str>,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<&'static str>,
}

/// Sanitizes a DSL unit name into a safe single-segment filename/systemd identifier.
pub fn sanitize_unit_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "r2r-unit".to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    while out.contains("..") {
        out = out.replace("..", "-");
    }
    let cleaned = out.trim_matches(|c| c == '.' || c == '-');
    if cleaned.is_empty() || matches!(cleaned, "." | "..") {
        "r2r-unit".to_string()
    } else {
        cleaned.to_string()
    }
}

fn build_seccomp_profile(eff_set: &BTreeSet<Effect>) -> OciSeccompProfile {
    let has_net = eff_set.contains(&Effect::Net) || eff_set.contains(&Effect::Elicit);
    let has_fs_write = eff_set.contains(&Effect::Io) || eff_set.contains(&Effect::DbWrite);
    let has_db_read = eff_set.contains(&Effect::DbRead);
    let has_clock = eff_set.contains(&Effect::Clock);
    let has_crypto = eff_set.contains(&Effect::Crypto);
    let has_proc = eff_set.contains(&Effect::Proc);
    let has_extern = eff_set.contains(&Effect::Extern);

    let mut syscalls = vec![OciSeccompSyscall {
        names: vec![
            "brk",
            "close",
            "exit",
            "exit_group",
            "fstat",
            "futex",
            "getpid",
            "lseek",
            "madvise",
            "mmap",
            "mprotect",
            "munmap",
            "read",
            "rt_sigaction",
            "rt_sigprocmask",
            "rt_sigreturn",
            "sched_getaffinity",
            "sigaltstack",
        ],
        action: "SCMP_ACT_ALLOW",
        comment: Some("baseline pure runtime syscalls"),
    }];

    if has_net {
        syscalls.push(OciSeccompSyscall {
            names: vec![
                "accept4",
                "bind",
                "connect",
                "listen",
                "recvfrom",
                "sendto",
                "socket",
            ],
            action: "SCMP_ACT_ALLOW",
            comment: Some("Effect::Net / Effect::Elicit socket syscalls"),
        });
    }

    if has_fs_write {
        syscalls.push(OciSeccompSyscall {
            names: vec![
                "fdatasync",
                "fsync",
                "openat",
                "renameat",
                "unlinkat",
                "write",
            ],
            action: "SCMP_ACT_ALLOW",
            comment: Some("Effect::Io / Effect::DbWrite filesystem syscalls"),
        });
    } else if has_db_read {
        syscalls.push(OciSeccompSyscall {
            names: vec!["openat", "pread64"],
            action: "SCMP_ACT_ALLOW",
            comment: Some("Effect::DbRead read-only file syscalls"),
        });
    }

    if has_clock {
        syscalls.push(OciSeccompSyscall {
            names: vec!["clock_gettime", "gettimeofday"],
            action: "SCMP_ACT_ALLOW",
            comment: Some("Effect::Clock time syscalls"),
        });
    }

    if has_crypto {
        syscalls.push(OciSeccompSyscall {
            names: vec!["getrandom"],
            action: "SCMP_ACT_ALLOW",
            comment: Some("Effect::Crypto CSPRNG entropy syscall"),
        });
    }

    let proc_syscalls = vec![
        "clone", "clone3", "execve", "execveat", "fork", "vfork", "wait4", "waitid",
    ];
    if has_proc {
        syscalls.push(OciSeccompSyscall {
            names: proc_syscalls,
            action: "SCMP_ACT_ALLOW",
            comment: Some("Effect::Proc subprocess execution syscalls"),
        });
    } else {
        syscalls.push(OciSeccompSyscall {
            names: proc_syscalls,
            action: "SCMP_ACT_ERRNO",
            comment: Some(if has_extern {
                "Effect::Extern without Effect::Proc: process spawn syscalls remain denied by default"
            } else {
                "Process spawn syscalls denied without Effect::Proc"
            }),
        });
    }

    OciSeccompProfile {
        default_action: "SCMP_ACT_ERRNO",
        architectures: vec!["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
        syscalls,
    }
}

fn generate_sandbox_with_memory(
    unit_name: &str,
    effects: &[Effect],
    max_rss_mb: Option<u64>,
) -> SandboxArtifacts {
    let safe_unit = sanitize_unit_name(unit_name);
    let mut eff_set: BTreeSet<Effect> = effects.iter().copied().collect();
    if eff_set.is_empty() {
        eff_set.insert(Effect::Pure);
    } else if eff_set.len() > 1 {
        eff_set.remove(&Effect::Pure);
    }

    let has_net = eff_set.contains(&Effect::Net) || eff_set.contains(&Effect::Elicit);
    let has_fs_write = eff_set.contains(&Effect::Io) || eff_set.contains(&Effect::DbWrite);
    let has_extern = eff_set.contains(&Effect::Extern);

    let mut unit = String::new();
    let _ = writeln!(unit, "[Unit]");
    let _ = writeln!(unit, "Description=r2r sandboxed service ({safe_unit})");
    if has_net {
        let _ = writeln!(unit, "After=network-online.target");
    }
    let _ = writeln!(unit);
    let _ = writeln!(unit, "[Service]");
    let _ = writeln!(unit, "Type=simple");
    let _ = writeln!(unit, "ExecStart=/usr/local/bin/{safe_unit}");
    let _ = writeln!(unit, "NoNewPrivileges=yes");
    let _ = writeln!(unit, "ProtectKernelTunables=yes");
    let _ = writeln!(unit, "ProtectKernelModules=yes");
    let _ = writeln!(unit, "ProtectControlGroups=yes");
    let _ = writeln!(unit, "ProtectKernelLogs=yes");
    let _ = writeln!(unit, "LockPersonality=yes");
    let _ = writeln!(unit, "RestrictRealtime=yes");
    let _ = writeln!(unit, "RestrictSUIDSGID=yes");
    let _ = writeln!(unit, "MemoryDenyWriteExecute=yes");
    let _ = writeln!(unit, "CapabilityBoundingSet=");
    let _ = writeln!(unit, "PrivateTmp=yes");
    let _ = writeln!(unit, "PrivateDevices=yes");
    let _ = writeln!(unit, "SystemCallArchitectures=native");
    if has_net {
        let _ = writeln!(unit, "PrivateNetwork=no");
        let _ = writeln!(unit, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6");
    } else {
        let _ = writeln!(unit, "PrivateNetwork=yes");
        let _ = writeln!(unit, "RestrictAddressFamilies=AF_UNIX");
    }
    if has_fs_write {
        let _ = writeln!(unit, "ProtectSystem=full");
        let _ = writeln!(unit, "ProtectHome=read-only");
        let _ = writeln!(unit, "StateDirectory={safe_unit}");
    } else {
        let _ = writeln!(unit, "ProtectSystem=strict");
        let _ = writeln!(unit, "ProtectHome=yes");
    }
    if let Some(mb) = max_rss_mb {
        let _ = writeln!(unit, "MemoryMax={mb}M");
    }
    if has_extern {
        let _ = writeln!(
            unit,
            "# Note: Effect::Extern declared; review clone/execve and FFI sandbox needs"
        );
    }
    let _ = writeln!(unit);
    let _ = writeln!(unit, "[Install]");
    let _ = writeln!(unit, "WantedBy=multi-user.target");

    let profile = build_seccomp_profile(&eff_set);
    let mut seccomp_json =
        serde_json::to_string_pretty(&profile).expect("seccomp profile JSON serialization");
    seccomp_json.push('\n');

    let wasi_profile = build_wasi_capabilities(&safe_unit, &eff_set);
    let mut wasi_capabilities_json =
        serde_json::to_string_pretty(&wasi_profile).expect("wasi capabilities JSON serialization");
    wasi_capabilities_json.push('\n');

    let eff_names: Vec<String> = eff_set.iter().map(ToString::to_string).collect();
    let net_mode = if has_net { "network=allowed" } else { "network=isolated" };
    let fs_mode = if has_fs_write { "fs=state-writable" } else { "fs=strict-readonly" };
    let mut summary = format!(
        "unit={safe_unit} effects=[{}] {net_mode} {fs_mode} seccomp_rules={}",
        eff_names.join(", "),
        profile.syscalls.len()
    );
    if let Some(mb) = max_rss_mb {
        let _ = write!(summary, " memory_max={mb}M");
    }
    if has_extern {
        summary.push_str(" extern_warning=clone_execve_review_required");
    }

    SandboxArtifacts {
        systemd_unit: unit,
        seccomp_json,
        wasi_capabilities_json,
        summary,
    }
}

/// Synthesizes least-privilege `systemd` hardening and OCI `seccomp` JSON
/// from a unit name and static effect list.
pub fn generate_sandbox(unit_name: &str, effects: &[Effect]) -> SandboxArtifacts {
    generate_sandbox_with_memory(unit_name, effects, None)
}

/// Synthesizes least-privilege `systemd` hardening and OCI `seccomp` JSON
/// directly from a compiled [`BuildManifest`].
pub fn generate_sandbox_for_manifest(manifest: &BuildManifest) -> SandboxArtifacts {
    let max_rss_mb = manifest.resource_budget.as_ref().and_then(|b| b.max_rss_mb);
    generate_sandbox_with_memory(&manifest.unit_name, &manifest.unit_effects, max_rss_mb)
}
