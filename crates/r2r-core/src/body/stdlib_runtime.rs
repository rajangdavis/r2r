//! Deterministic, zero-unsafe Rust runtime helpers emitted on demand for the pure-`.rbst` stdlib.

use std::collections::BTreeSet;

/// Emits only the runtime helper blocks requested by `tags` in deterministic order.
pub fn emit_stdlib_runtime(tags: &BTreeSet<String>) -> String {
    let mut out = String::new();
    let needs_find = !tags.contains("no_find_byte")
        && (tags.contains("json_read") || tags.contains("json_fast") || tags.contains("json_scan")
            || tags.contains("json_stream") || tags.contains("stream_line") || tags.contains("par_line")
            || tags.contains("memchr") || tags.contains("bytes_scan") || tags.contains("str_fields"));
    if needs_find {
        if tags.contains("memchr") {
            out.push_str(FIND_BYTE_MEMCHR_RUNTIME);
            out.push_str(super::stdlib_bytes_runtime::FIND_BYTE_EXTRA_MEMCHR_RUNTIME);
        } else {
            out.push_str(FIND_BYTE_SWAR_RUNTIME);
            out.push_str(super::stdlib_bytes_runtime::FIND_BYTE_EXTRA_SWAR_RUNTIME);
        }
        out.push_str(HAS_CTRL_SWAR_RUNTIME);
    }
    if tags.contains("fs_helpers") { out.push_str(FS_HELPERS_RUNTIME); }
    if tags.contains("fs_cli_helpers") { out.push_str(super::stdlib_cli_runtime::FS_CLI_HELPERS_RUNTIME); }
    if tags.contains("fs_walk") { out.push_str(FS_WALK_RUNTIME); }
    if tags.contains("fs_dir") { out.push_str(super::stdlib_dir_runtime::FS_DIR_RUNTIME); }
    if tags.contains("path_contained") { out.push_str(PATH_CONTAINED_RUNTIME); }
    if tags.contains("crypto_sha256") { out.push_str(CRYPTO_SHA256_RUNTIME); }
    if tags.contains("crypto_hex") { out.push_str(CRYPTO_HEX_RUNTIME); }
    if tags.contains("time_helpers") { out.push_str(TIME_HELPERS_RUNTIME); }
    if tags.contains("proc_output") { out.push_str(PROC_OUTPUT_RUNTIME); }
    if tags.contains("proc_cli") { out.push_str(super::stdlib_cli_runtime::PROC_CLI_RUNTIME); }
    if tags.contains("crypto_aead") { out.push_str(super::stdlib_cli_runtime::CRYPTO_AEAD_RUNTIME); }
    if tags.contains("base64_helpers") { out.push_str(BASE64_HELPERS_RUNTIME); out.push_str(super::stdlib_bytes_runtime::BASE64_DECODE_RUNTIME); }
    if tags.contains("bytes_helpers") { out.push_str(super::stdlib_bytes_runtime::BYTES_HELPERS_RUNTIME); }
    if tags.contains("bytes_scan") { out.push_str(super::stdlib_bytes_runtime::BYTES_SCAN_RUNTIME); }
    if tags.contains("str_fields") { out.push_str(super::stdlib_bytes_runtime::STR_FIELDS_RUNTIME); }
    if tags.contains("aho_corasick") { out.push_str(super::stdlib_bytes_runtime::STRING_MATCHER_RUNTIME); }
    if tags.contains("json_helpers") { out.push_str(JSON_HELPERS_RUNTIME); }
    if tags.contains("json_read") { out.push_str(super::stdlib_json_runtime::JSON_READ_RUNTIME); }
    if tags.contains("json_fast") { out.push_str(super::stdlib_json_fast::JSON_FAST_RUNTIME); }
    if tags.contains("json_scan") { out.push_str(super::stdlib_json_scan::JSON_SCAN_RUNTIME); }
    if tags.contains("json_stream") { out.push_str(super::stdlib_json_stream::JSON_STREAM_RUNTIME); }
    if tags.contains("sqlite_runtime") { out.push_str(SQLITE_RUNTIME); }
    if tags.contains("stdin_helpers") { out.push_str(STDIN_HELPERS_RUNTIME); }
    if tags.contains("stdin_line") { out.push_str(super::stdlib_cli_runtime::STDIN_LINE_RUNTIME); }
    if !tags.contains("no_io_buffered") {
        if tags.contains("io_buffered") || tags.contains("par_line") || tags.contains("json_fast") || tags.contains("json_scan") || tags.contains("json_stream") {
            out.push_str(super::stdlib_stream::IO_BUFFERED_RUNTIME);
        } else if tags.contains("io_helpers") {
            out.push_str(IO_HELPERS_RUNTIME);
        }
    }
    if tags.contains("par_line") { out.push_str(super::stdlib_par::PAR_LINE_RUNTIME); }
    if tags.contains("runtime_regex") { out.push_str(super::regexp_ops::RUNTIME_REGEX_RUNTIME); }
    if tags.contains("par_walk") { out.push_str(super::stdlib_dir_runtime::PAR_WALK_RUNTIME); if tags.contains("io_buffered") && !tags.contains("no_io_buffered") { out.push_str(super::stdlib_dir_runtime::PAR_WALK_IO_RUNTIME); } }
    super::secret::append_secret_runtime(tags, &mut out);
    out
}

const FIND_BYTE_MEMCHR_RUNTIME: &str = r#"
#[allow(dead_code)]
#[inline]
fn r2r_find_byte(h: &[u8], b: u8) -> Option<usize> { memchr::memchr(b, h) }

#[allow(dead_code)]
#[inline]
fn r2r_find_byte2(h: &[u8], a: u8, b: u8) -> Option<usize> { memchr::memchr2(a, b, h) }
"#;

const FIND_BYTE_SWAR_RUNTIME: &str = r#"
#[allow(dead_code)]
#[inline]
fn r2r_find_byte(h: &[u8], b: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let mask = LO * (b as u64);
    let mut chunks = h.chunks_exact(8);
    let mut i = 0usize;
    for c in chunks.by_ref() {
        let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        let x = w ^ mask;
        let m = x.wrapping_sub(LO) & !x & HI;
        if m != 0 { return Some(i + ((m.trailing_zeros() >> 3) as usize)); }
        i += 8;
    }
    for (j, &x) in chunks.remainder().iter().enumerate() {
        if x == b { return Some(i + j); }
    }
    None
}

#[allow(dead_code)]
#[inline]
fn r2r_find_byte2(h: &[u8], a: u8, b: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let ma = LO * (a as u64);
    let mb = LO * (b as u64);
    let mut chunks = h.chunks_exact(8);
    let mut i = 0usize;
    for c in chunks.by_ref() {
        let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        let xa = w ^ ma;
        let xb = w ^ mb;
        let m = ((xa.wrapping_sub(LO) & !xa) | (xb.wrapping_sub(LO) & !xb)) & HI;
        if m != 0 { return Some(i + ((m.trailing_zeros() >> 3) as usize)); }
        i += 8;
    }
    for (j, &x) in chunks.remainder().iter().enumerate() {
        if x == a || x == b { return Some(i + j); }
    }
    None
}
"#;

const HAS_CTRL_SWAR_RUNTIME: &str = r#"
#[allow(dead_code)]
#[inline]
fn r2r_has_ctrl_byte(h: &[u8]) -> bool {
    const CTRL: u64 = 0x2020_2020_2020_2020;
    const HI: u64 = 0x8080_8080_8080_8080;
    let mut chunks = h.chunks_exact(8);
    for c in chunks.by_ref() {
        let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        if (w.wrapping_sub(CTRL) & !w & HI) != 0 { return true; }
    }
    chunks.remainder().iter().any(|&b| b < 0x20)
}
"#;
const FS_HELPERS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_fs_read_dir(path: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(path).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

#[allow(dead_code)]
fn r2r_fs_file_size(path: &str) -> Result<i64, String> {
    let m = std::fs::metadata(path).map_err(|e| e.to_string())?;
    Ok(i64::try_from(m.len()).unwrap_or(i64::MAX))
}
"#;

const FS_WALK_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_fs_walk_files(
    root: &str,
    max_files: i64,
    max_bytes: i64,
    skip_dirs: &[String],
) -> Result<Vec<String>, String> {
    if max_files < 0 { return Err("max_files must be >= 0".to_string()); }
    if max_bytes < 0 { return Err("max_bytes must be >= 0".to_string()); }
    let max_files_usize = usize::try_from(max_files).unwrap_or(usize::MAX);
    let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let canon_root = std::fs::canonicalize(root).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut stack = vec![canon_root.clone()];
    while let Some(dir) = stack.pop() {
        if out.len() >= max_files_usize { break; }
        let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
        for ent in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let ent = ent.map_err(|e| e.to_string())?;
            entries.push((ent.file_name().to_string_lossy().into_owned(), ent.path()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut subdirs = Vec::new();
        for (name, path) in entries {
            if out.len() >= max_files_usize { break; }
            if !path.starts_with(&canon_root) { continue; }
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue; };
            if meta.file_type().is_symlink() { continue; }
            if meta.is_dir() {
                if !skip_dirs.iter().any(|s| s == &name) { subdirs.push(path); }
            } else if meta.is_file() {
                let len = meta.len();
                if len > max_bytes_u64 || total_bytes.saturating_add(len) > max_bytes_u64 { continue; }
                if let Ok(rel) = path.strip_prefix(&canon_root) {
                    let rel_str = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
                    out.push(rel_str);
                    total_bytes = total_bytes.saturating_add(len);
                }
            }
        }
        for sd in subdirs.into_iter().rev() { stack.push(sd); }
    }
    out.sort();
    Ok(out)
}
"#;

const PATH_CONTAINED_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_path_contained_join(root: &str, rel: &str) -> Result<String, String> {
    if rel.is_empty() { return Err("relative path must not be empty".to_string()); }
    if rel.contains('\0') { return Err(format!("path `{rel}` must not contain NUL bytes")); }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(format!("path `{rel}` must be relative, not absolute"));
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!("path `{rel}` must not contain a drive prefix"));
    }
    for seg in rel.split(['/', '\\']) {
        if seg == ".." { return Err(format!("path `{rel}` must not contain `..` traversal")); }
    }
    let rel_path = std::path::Path::new(rel);
    if rel_path.is_absolute() { return Err(format!("path `{rel}` must be relative")); }
    for comp in rel_path.components() {
        if matches!(comp, std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_)) {
            return Err(format!("path `{rel}` contains disallowed component"));
        }
    }
    let canon_root = std::fs::canonicalize(root).map_err(|e| format!("failed to resolve root `{root}`: {e}"))?;
    let joined = canon_root.join(rel_path);
    if let Ok(meta) = std::fs::symlink_metadata(&joined) {
        if meta.file_type().is_symlink() {
            let canon = std::fs::canonicalize(&joined).map_err(|e| format!("symlink `{rel}` cannot be resolved safely: {e}"))?;
            if !canon.starts_with(&canon_root) {
                return Err(format!("path `{rel}` escapes root `{root}` via symlink"));
            }
            return Ok(canon.to_string_lossy().into_owned());
        }
    }
    let mut cur = joined.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while std::fs::symlink_metadata(cur).is_err() {
        if let Some(name) = cur.file_name() { tail.push(name.to_os_string()); }
        match cur.parent() {
            Some(p) => cur = p,
            None => return Err(format!("path `{rel}` escapes root `{root}`")),
        }
    }
    let canon_anc = std::fs::canonicalize(cur).map_err(|e| format!("failed to canonicalize `{rel}`: {e}"))?;
    if !canon_anc.starts_with(&canon_root) {
        return Err(format!("path `{rel}` escapes root `{root}` via symlink"));
    }
    let mut resolved = canon_anc;
    for part in tail.into_iter().rev() { resolved.push(part); }
    Ok(resolved.to_string_lossy().into_owned())
}
"#;

const CRYPTO_SHA256_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_crypto_sha256_hex(input: &str) -> String { r2r_crypto_sha256_bytes(input.as_bytes()) }

#[allow(dead_code)]
fn r2r_crypto_sha256_bytes(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(bytes.len() + 72);
    padded.extend_from_slice(bytes);
    padded.push(0x80);
    while (padded.len() % 64) != 56 { padded.push(0); }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut hex = String::with_capacity(64);
    for word in h { hex.push_str(&format!("{word:08x}")); }
    hex
}
"#;

const CRYPTO_HEX_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_crypto_hex_encode(input: &str) -> String {
    let hex_nibble = |n: u8| -> char {
        let n = n & 0x0f;
        let is_alpha = (9u8.wrapping_sub(n) >> 7) & 1;
        (b'0' + n + is_alpha * (b'a' - b'0' - 10)) as char
    };
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0f));
    }
    out
}
"#;

const TIME_HELPERS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_time_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[allow(dead_code)]
fn r2r_time_elapsed_ms(start_ms: i64) -> i64 {
    r2r_time_now_ms().saturating_sub(start_ms)
}

#[allow(dead_code)]
fn r2r_time_sleep_ms(ms: i64) {
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms as u64));
    }
}
"#;

const BASE64_HELPERS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_base64_encode(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::with_capacity((bytes.len() / 3 + usize::from(bytes.len() % 3 != 0)) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}
"#;

const PROC_OUTPUT_RUNTIME: &str = r#"
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct R2rProcOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

#[allow(dead_code)]
fn r2r_proc_from_output(out: std::process::Output) -> R2rProcOutput {
    R2rProcOutput {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[allow(dead_code)]
fn r2r_proc_run(cmd: &str, args: &[String]) -> Result<R2rProcOutput, String> {
    std::process::Command::new(cmd).args(args).output()
        .map(r2r_proc_from_output).map_err(|e| format!("failed to run `{cmd}`: {e}"))
}

#[allow(dead_code)]
fn r2r_proc_status(cmd: &str, args: &[String]) -> Result<i32, String> {
    std::process::Command::new(cmd).args(args).status()
        .map(|s| s.code().unwrap_or(-1)).map_err(|e| format!("failed to run `{cmd}`: {e}"))
}

#[allow(dead_code)]
fn r2r_proc_run_in(dir: &str, cmd: &str, args: &[String]) -> Result<R2rProcOutput, String> {
    std::process::Command::new(cmd).args(args).current_dir(dir).output()
        .map(r2r_proc_from_output).map_err(|e| format!("failed to run `{cmd}` in `{dir}`: {e}"))
}

#[allow(dead_code)]
fn r2r_proc_apply_env(c: &mut std::process::Command, env_pairs: &[String]) -> Result<(), String> {
    for pair in env_pairs {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("invalid env pair `{pair}`: expected `KEY=VALUE`"));
        };
        if k.is_empty() || k.contains('\0') || v.contains('\0') {
            return Err(format!("invalid env key or value in `{pair}`"));
        }
        c.env(k, v);
    }
    Ok(())
}

#[allow(dead_code)]
fn r2r_proc_run_with_env(cmd: &str, args: &[String], env_pairs: &[String]) -> Result<R2rProcOutput, String> {
    let mut c = std::process::Command::new(cmd);
    c.args(args);
    r2r_proc_apply_env(&mut c, env_pairs)?;
    c.output().map(r2r_proc_from_output).map_err(|e| format!("failed to run `{cmd}` with env: {e}"))
}

#[allow(dead_code)]
fn r2r_proc_run_with_clean_env(cmd: &str, args: &[String], env_pairs: &[String]) -> Result<R2rProcOutput, String> {
    let mut c = std::process::Command::new(cmd);
    c.args(args).env_clear();
    r2r_proc_apply_env(&mut c, env_pairs)?;
    c.output().map(r2r_proc_from_output).map_err(|e| format!("failed to run `{cmd}` with clean env: {e}"))
}

#[allow(dead_code)]
fn r2r_proc_status_with_env(cmd: &str, args: &[String], env_pairs: &[String]) -> Result<i32, String> {
    let mut c = std::process::Command::new(cmd);
    c.args(args);
    r2r_proc_apply_env(&mut c, env_pairs)?;
    c.status().map(|s| s.code().unwrap_or(-1)).map_err(|e| format!("failed to run `{cmd}`: {e}"))
}
"#;

const JSON_HELPERS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[allow(dead_code)]
fn r2r_json_str(s: &str) -> String { format!("\"{}\"", r2r_json_escape(s)) }

#[allow(dead_code)]
fn r2r_json_opt_str(o: Option<&str>) -> String {
    match o { Some(s) => r2r_json_str(s), None => "null".to_string() }
}

#[allow(dead_code)]
fn r2r_json_kv(k: &str, raw_json: &str) -> String { format!("\"{}\":{}", r2r_json_escape(k), raw_json) }

#[allow(dead_code)]
fn r2r_json_array(items: &[String]) -> String { format!("[{}]", items.join(",")) }

#[allow(dead_code)]
fn r2r_json_object(pairs: &[String]) -> String { format!("{{{}}}", pairs.join(",")) }
"#;

const SQLITE_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_sqlite_validate_ext(db_path: &str) -> Result<(), String> {
    let ext = std::path::Path::new(db_path).extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("sqlite" | "db" | "sqlite3") => Ok(()),
        _ => Err(format!("refused sqlite path `{db_path}`: extension must be .sqlite, .db, or .sqlite3")),
    }
}

#[allow(dead_code)]
fn r2r_sqlite_val_to_string(v: rusqlite::types::ValueRef<'_>) -> String {
    match v {
        rusqlite::types::ValueRef::Null => String::new(),
        rusqlite::types::ValueRef::Integer(i) => i.to_string(),
        rusqlite::types::ValueRef::Real(f) => f.to_string(),
        rusqlite::types::ValueRef::Text(b) => String::from_utf8_lossy(b).into_owned(),
        rusqlite::types::ValueRef::Blob(b) => {
            let mut hex = String::with_capacity(b.len() * 2);
            for byte in b { hex.push_str(&format!("{byte:02x}")); }
            hex
        }
    }
}

#[allow(dead_code)]
fn r2r_sqlite_query_rows(db_path: &str, sql: &str, params: &[String]) -> Result<Vec<Vec<String>>, String> {
    r2r_sqlite_validate_ext(db_path)?;
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = rusqlite::Connection::open_with_flags(db_path, flags).map_err(|e| e.to_string())?;
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let col_count = stmt.column_count();
    let mut rows = stmt.query(rusqlite::params_from_iter(params.iter())).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let mut cols = Vec::with_capacity(col_count);
        for i in 0..col_count {
            cols.push(r2r_sqlite_val_to_string(row.get_ref(i).map_err(|e| e.to_string())?));
        }
        out.push(cols);
    }
    Ok(out)
}

#[allow(dead_code)]
fn r2r_sqlite_query_scalar(db_path: &str, sql: &str, params: &[String]) -> Result<Option<String>, String> {
    r2r_sqlite_validate_ext(db_path)?;
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = rusqlite::Connection::open_with_flags(db_path, flags).map_err(|e| e.to_string())?;
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params.iter())).map_err(|e| e.to_string())?;
    if let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let val = row.get_ref(0).map_err(|e| e.to_string())?;
        if matches!(val, rusqlite::types::ValueRef::Null) { Ok(None) } else { Ok(Some(r2r_sqlite_val_to_string(val))) }
    } else { Ok(None) }
}

#[allow(dead_code)]
fn r2r_sqlite_exec(db_path: &str, sql: &str, params: &[String]) -> Result<i64, String> {
    r2r_sqlite_validate_ext(db_path)?;
    let conn = rusqlite::Connection::open(db_path).map_err(|e| e.to_string())?;
    let changed = conn.execute(sql, rusqlite::params_from_iter(params.iter())).map_err(|e| e.to_string())?;
    Ok(i64::try_from(changed).unwrap_or(i64::MAX))
}

#[allow(dead_code)]
fn r2r_sqlite_exec_batch(db_path: &str, sql: &str) -> Result<(), String> {
    r2r_sqlite_validate_ext(db_path)?;
    let conn = rusqlite::Connection::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(sql).map_err(|e| e.to_string())
}
"#;

const STDIN_HELPERS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_stdin_read_all() -> Result<String, String> {
    use std::io::Read as _;
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    let mut buf = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("stdin read failed: {e}"))?;
    if (buf.len() as u64) > MAX_BYTES {
        return Err("stdin exceeds 16 MiB limit".to_string());
    }
    String::from_utf8(buf).map_err(|e| format!("stdin is not valid UTF-8: {e}"))
}
"#;

const IO_HELPERS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_io_print(s: &str) {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

#[allow(dead_code)]
fn r2r_io_puts(s: &str) {
    println!("{s}");
}

#[allow(dead_code)]
fn r2r_io_eprintln(s: &str) {
    eprintln!("{s}");
}

#[allow(dead_code)]
fn r2r_io_flush() {
    use std::io::Write as _;
    let _ = std::io::stdout().lock().flush();
}
"#;
