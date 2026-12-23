//! Zero-unsafe runtime helpers for interactive CLI, FS metadata/ops, stdin lines, and AEAD crypto.

pub(super) const FS_CLI_HELPERS_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_fs_mtime_ms(path: &str) -> Result<i64, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    let mtime = meta.modified().map_err(|e| e.to_string())?;
    match mtime.duration_since(std::time::UNIX_EPOCH) {
        Ok(dur) => Ok(i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)),
        Err(err) => Ok(-(i64::try_from(err.duration().as_millis()).unwrap_or(i64::MAX))),
    }
}
"#;

pub(super) const STDIN_LINE_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_stdin_read_line_from<R: std::io::BufRead>(reader: &mut R) -> Result<Option<String>, String> {
    const MAX_LINE_BYTES: usize = 1024 * 1024;
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().map_err(|e| format!("stdin read failed: {e}"))?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > MAX_LINE_BYTES + 2 {
                return Err("stdin line exceeds 1 MiB limit".to_string());
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let n = avail.len();
        if buf.len().saturating_add(n) > MAX_LINE_BYTES {
            return Err("stdin line exceeds 1 MiB limit".to_string());
        }
        buf.extend_from_slice(avail);
        reader.consume(n);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.len() > MAX_LINE_BYTES {
        return Err("stdin line exceeds 1 MiB limit".to_string());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("stdin line is not valid UTF-8: {e}"))
}

#[allow(dead_code)]
fn r2r_stdin_read_line() -> Result<Option<String>, String> {
    let mut stdin = std::io::stdin().lock();
    r2r_stdin_read_line_from(&mut stdin)
}
"#;

pub(super) const PROC_CLI_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_proc_exec_interactive(cmd: &str, args: &[String]) -> Result<i64, String> {
    let status = std::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .map_err(|e| format!("failed to run `{cmd}`: {e}"))?;
    Ok(i64::from(status.code().unwrap_or(1)))
}

#[allow(dead_code)]
fn r2r_proc_run_stdin(cmd: &str, args: &[String], stdin_data: &str) -> Result<String, String> {
    use std::io::Write as _;
    let mut child = std::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn `{cmd}`: {e}"))?;
    let stdin_bytes = stdin_data.as_bytes().to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || stdin.write_all(&stdin_bytes))
    });
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed to wait for `{cmd}`: {e}"))?;
    if let Some(handle) = writer {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Ok(Err(e)) => return Err(format!("failed to write stdin for `{cmd}`: {e}")),
            Err(_) => return Err(format!("stdin writer thread panicked for `{cmd}`")),
        }
    }
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("`{cmd}` exited with status {}", out.status.code().unwrap_or(1))
        } else {
            msg.to_string()
        });
    }
    String::from_utf8(out.stdout)
        .map_err(|e| format!("`{cmd}` stdout is not valid UTF-8: {e}"))
}
"#;

pub(super) const CRYPTO_AEAD_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_crypto_random_hex(num_bytes: i64) -> Result<String, String> {
    use ring::rand::SecureRandom as _;
    if !(1..=1024).contains(&num_bytes) {
        return Err(format!("num_bytes must be in 1..=1024, got {num_bytes}"));
    }
    let mut buf = vec![0u8; num_bytes as usize];
    ring::rand::SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| "system csprng failed".to_string())?;
    let hex_nibble = |n: u8| -> char {
        let n = n & 0x0f;
        let is_alpha = (9u8.wrapping_sub(n) >> 7) & 1;
        (b'0' + n + is_alpha * (b'a' - b'0' - 10)) as char
    };
    let mut out = String::with_capacity(buf.len() * 2);
    for b in buf {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0f));
    }
    Ok(out)
}

#[allow(dead_code)]
fn r2r_crypto_derive_aead_key(
    key: &str,
    salt: &str,
    info: &str,
) -> Result<ring::aead::LessSafeKey, String> {
    struct Aes256KeyLen;
    impl ring::hkdf::KeyType for Aes256KeyLen {
        fn len(&self) -> usize { 32 }
    }
    if key.len() < 32 {
        return Err("AEAD key must be at least 32 bytes long".to_string());
    }
    let hkdf_salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt.as_bytes());
    let prk = hkdf_salt.extract(key.as_bytes());
    let info_slice = [info.as_bytes()];
    let okm = prk
        .expand(&info_slice, Aes256KeyLen)
        .map_err(|_| "hkdf expand failed".to_string())?;
    let mut raw = [0u8; 32];
    okm.fill(&mut raw).map_err(|_| "hkdf fill failed".to_string())?;
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &raw)
        .map_err(|_| "aes key init failed".to_string())?;
    Ok(ring::aead::LessSafeKey::new(unbound))
}

#[allow(dead_code)]
fn r2r_crypto_aes256_gcm_encrypt(
    key: &str,
    plaintext: &str,
    salt: &str,
    info: &str,
) -> Result<String, String> {
    use base64::Engine as _;
    use ring::rand::SecureRandom as _;
    let aead_key = r2r_crypto_derive_aead_key(key, salt, info)?;
    let mut nonce_bytes = [0u8; 12];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| "system csprng failed".to_string())?;
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.as_bytes().to_vec();
    aead_key
        .seal_in_place_append_tag(nonce, ring::aead::Aad::empty(), &mut in_out)
        .map_err(|_| "aes256-gcm encryption failed".to_string())?;
    let mut combined = Vec::with_capacity(12 + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Ok(base64::engine::general_purpose::STANDARD.encode(combined))
}

#[allow(dead_code)]
fn r2r_crypto_aes256_gcm_decrypt(
    key: &str,
    encoded: &str,
    salt: &str,
    info: &str,
) -> Result<String, String> {
    use base64::Engine as _;
    let aead_key = r2r_crypto_derive_aead_key(key, salt, info)?;
    let cleaned: Vec<u8> = encoded
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .map_err(|_| "base64 decode failed".to_string())?;
    if raw.len() < 28 {
        return Err("aes256-gcm ciphertext too short".to_string());
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&raw[..12]);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let mut buf = raw[12..].to_vec();
    let plain = aead_key
        .open_in_place(nonce, ring::aead::Aad::empty(), &mut buf)
        .map_err(|_| "aes256-gcm authentication tag verification failed".to_string())?;
    String::from_utf8(plain.to_vec())
        .map_err(|_| "aes256-gcm plaintext is not valid UTF-8".to_string())
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::{BodyCompiler, BodyConfig};
    use crate::domain::NoopExtension;
    use crate::types::Type;
    use r2r_zero::EffectMask;
    use std::process::Command;

    #[test]
    fn compiles_and_executes_pure_std_cli_runtimes() {
        let dir = std::env::temp_dir().join(format!("r2r-cli-rt-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let rs_path = dir.join("probe.rs");
        let bin_path = dir.join("probe_bin");
        let harness = r#"
fn main() {
    let base = std::env::temp_dir().join(format!("r2r-cli-rt-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let f1 = base.join("a.txt");
    let f2 = base.join("b.txt");
    std::fs::write(&f1, b"hi").unwrap();
    let mt = r2r_fs_mtime_ms(f1.to_str().unwrap()).unwrap();
    assert!(mt > 0);
    assert!(r2r_fs_mtime_ms(base.join("missing").to_str().unwrap()).is_err());
    std::fs::rename(&f1, &f2).unwrap();
    assert!(!f1.exists() && f2.exists());
    std::fs::remove_file(&f2).unwrap();
    assert!(!f2.exists());
    assert!(std::fs::remove_file(&f2).is_err());

    let mut cur = std::io::Cursor::new(b"alpha\r\nbeta\n".to_vec());
    assert_eq!(r2r_stdin_read_line_from(&mut cur).unwrap(), Some("alpha".to_string()));
    assert_eq!(r2r_stdin_read_line_from(&mut cur).unwrap(), Some("beta".to_string()));
    assert_eq!(r2r_stdin_read_line_from(&mut cur).unwrap(), None);
    let mut bad_utf8 = std::io::Cursor::new(vec![0xff, 0xfe, b'\n']);
    assert!(r2r_stdin_read_line_from(&mut bad_utf8).is_err());
    let mut too_long = std::io::Cursor::new(vec![b'a'; (1024 * 1024) + 2]);
    assert!(r2r_stdin_read_line_from(&mut too_long).is_err());

    let out = r2r_proc_run_stdin("cat", &[], "hello\nworld").unwrap();
    assert_eq!(out, "hello\nworld");
    let big = "x".repeat(256 * 1024);
    assert_eq!(r2r_proc_run_stdin("cat", &[], &big).unwrap().len(), big.len());
    assert!(r2r_proc_run_stdin("sh", &["-c".to_string(), "echo boom >&2; exit 3".to_string()], "").is_err());
    assert_eq!(r2r_proc_exec_interactive("true", &[]).unwrap(), 0);
    assert_eq!(r2r_proc_exec_interactive("false", &[]).unwrap(), 1);
    let _ = std::fs::remove_dir_all(&base);
}
"#;
        let src = format!("{FS_CLI_HELPERS_RUNTIME}\n{STDIN_LINE_RUNTIME}\n{PROC_CLI_RUNTIME}\n{harness}");
        std::fs::write(&rs_path, src).expect("write probe.rs");
        let compile = Command::new("rustc")
            .args(["--edition", "2021", "-D", "warnings", "-o"])
            .arg(&bin_path)
            .arg(&rs_path)
            .output()
            .expect("spawn rustc");
        assert!(compile.status.success(), "rustc failed: {}", String::from_utf8_lossy(&compile.stderr));
        let run = Command::new(&bin_path).output().expect("run probe_bin");
        assert!(run.status.success(), "probe_bin failed: {}", String::from_utf8_lossy(&run.stderr));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lowers_new_cli_fs_io_stdin_proc_crypto_primitives() {
        let src = r##"
            t = Io.tty?
            Io.flush
            line = Stdin.read_line!
            Fs.rename!("/tmp/a", "/tmp/b")
            Fs.remove_file!("/tmp/b")
            mt = Fs.mtime_ms!("/tmp/c")
            rc = Proc.exec_interactive!("true", [])
            out = Proc.run_stdin!("cat", [], "hi")
            hx = Crypto.random_hex!(16)
            enc = Crypto.aes256_gcm_encrypt!("0123456789abcdef0123456789abcdef", "secret", "salt", "info")
            dec = Crypto.aes256_gcm_decrypt!("0123456789abcdef0123456789abcdef", enc, "salt", "info")
            "#{t}|#{line || ""}|#{mt}|#{rc}|#{out}|#{hx}|#{dec}"
        "##;
        let body = BodyCompiler::compile_source(BodyConfig::new("t.rbst", src, &NoopExtension).with_expected_return(Type::string())).expect("lower");
        assert!(body.inferred_effects.contains(EffectMask::IO));
        assert!(body.inferred_effects.contains(EffectMask::PROC));
        assert!(body.inferred_effects.contains(EffectMask::CRYPTO));
        assert!(body.inferred_effects.contains(EffectMask::FALLIBLE));
        for tag in ["fs_cli_helpers", "stdin_line", "proc_cli", "crypto_aead", "io_helpers"] {
            assert!(body.stdlib_runtime.contains(tag), "missing runtime tag {tag} in {:?}", body.stdlib_runtime);
        }
        for needle in ["r2r_fs_mtime_ms(", "r2r_stdin_read_line()", "r2r_proc_exec_interactive(", "r2r_proc_run_stdin(", "r2r_crypto_random_hex(", "r2r_crypto_aes256_gcm_encrypt(", "r2r_crypto_aes256_gcm_decrypt(", "is_terminal(&std::io::stdin())", "r2r_io_flush()"] {
            assert!(body.code.contains(needle), "missing lowered call {needle} in {}", body.code);
        }
    }
}
