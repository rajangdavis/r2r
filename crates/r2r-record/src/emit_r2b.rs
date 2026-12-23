//! Pure-Rust codegen for Wave R2b: `record_crypto` (`encrypts`) and `generates_token_for` helpers.

use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::ModelSpec;
use crate::model_ext::rust_field_ident;
use crate::model_r2b::{sql_has_encrypts, sql_has_token_generators, token_purpose_fn_suffix};
use crate::util::rust_str_lit;
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

const ENCRYPTS_RUNTIME_BODY: &str = r##"    pub const ENVELOPE_PREFIX: &str = "sokuryuenc1:";

    pub struct RecordEncryptionKeys {
        primary: [u8; 32],
        deterministic: [u8; 32],
        det_nonce_key: [u8; 32],
        previous_primary: Vec<[u8; 32]>,
        previous_deterministic: Vec<[u8; 32]>,
    }

    impl std::fmt::Debug for RecordEncryptionKeys {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RecordEncryptionKeys")
                .field("primary", &"[REDACTED]")
                .field("deterministic", &"[REDACTED]")
                .field("det_nonce_key", &"[REDACTED]")
                .field("previous_primary", &format_args!("[REDACTED] ({})", self.previous_primary.len()))
                .field("previous_deterministic", &format_args!("[REDACTED] ({})", self.previous_deterministic.len()))
                .finish()
        }
    }

    impl Drop for RecordEncryptionKeys {
        fn drop(&mut self) {
            use zeroize::Zeroize as _;
            self.primary.zeroize();
            self.deterministic.zeroize();
            self.det_nonce_key.zeroize();
            for k in &mut self.previous_primary { k.zeroize(); }
            self.previous_primary.clear();
            for k in &mut self.previous_deterministic { k.zeroize(); }
            self.previous_deterministic.clear();
        }
    }

    static KEYS: std::sync::OnceLock<std::sync::RwLock<Option<RecordEncryptionKeys>>> = std::sync::OnceLock::new();

    fn derive_key_32(ikm: &[u8], info: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {
        let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"sokuryu/record/enc/salt/v1");
        let prk = salt.extract(ikm);
        let info_arr = [info];
        let okm = prk.expand(&info_arr, KeyLen32).expect("32-byte HKDF expand");
        let mut out = zeroize::Zeroizing::new([0u8; 32]);
        okm.fill(&mut *out).expect("32-byte HKDF fill");
        out
    }

    pub fn init_encryption_keys(
        primary_raw: &[u8],
        deterministic_raw: Option<&[u8]>,
        previous_raw: &[Vec<u8>],
    ) -> Result<(), String> {
        if primary_raw.len() < 32 {
            return Err("encryption primary key must be at least 32 bytes".to_string());
        }
        if let Some(det) = deterministic_raw {
            if det.len() < 32 {
                return Err("encryption deterministic key must be at least 32 bytes".to_string());
            }
        }
        let primary = derive_key_32(primary_raw, b"sokuryu/record/enc/primary/v1");
        let det_ikm = deterministic_raw.unwrap_or(primary_raw);
        let deterministic = derive_key_32(det_ikm, b"sokuryu/record/enc/det/v1");
        let det_nonce_key = derive_key_32(det_ikm, b"sokuryu/record/enc/det-nonce/v1");
        let mut previous_primary = Vec::with_capacity(previous_raw.len());
        let mut previous_deterministic = Vec::with_capacity(previous_raw.len());
        for prev in previous_raw {
            if prev.len() < 32 {
                return Err("previous encryption key must be at least 32 bytes".to_string());
            }
            previous_primary.push(*derive_key_32(prev, b"sokuryu/record/enc/primary/v1"));
            previous_deterministic.push(*derive_key_32(prev, b"sokuryu/record/enc/det/v1"));
        }
        let lock = KEYS.get_or_init(|| std::sync::RwLock::new(None));
        let mut guard = lock.write().map_err(|_| "encryption key lock poisoned".to_string())?;
        *guard = Some(RecordEncryptionKeys {
            primary: *primary,
            deterministic: *deterministic,
            det_nonce_key: *det_nonce_key,
            previous_primary,
            previous_deterministic,
        });
        Ok(())
    }

    fn env_non_empty(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }

    pub fn init_from_env_fail_closed() -> Result<(), String> {
        use zeroize::Zeroize as _;
        let primary = zeroize::Zeroizing::new(
            env_non_empty("SOKURYU_ENCRYPTION_PRIMARY_KEY")
                .or_else(|| env_non_empty("ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY"))
                .ok_or_else(|| "missing SOKURYU_ENCRYPTION_PRIMARY_KEY".to_string())?,
        );
        let det = zeroize::Zeroizing::new(
            env_non_empty("SOKURYU_ENCRYPTION_DETERMINISTIC_KEY")
                .or_else(|| env_non_empty("ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY")),
        );
        let prev_raw = zeroize::Zeroizing::new(
            env_non_empty("SOKURYU_ENCRYPTION_PREVIOUS_KEYS")
                .or_else(|| env_non_empty("ACTIVE_RECORD_ENCRYPTION_PREVIOUS_KEYS")),
        );
        let mut previous: Vec<Vec<u8>> = prev_raw
            .as_deref()
            .map(|s| s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(|p| p.as_bytes().to_vec()).collect())
            .unwrap_or_default();
        let res = init_encryption_keys(primary.as_bytes(), det.as_deref().map(str::as_bytes), &previous);
        for p in &mut previous { p.zeroize(); }
        res
    }

    pub fn encrypt_field(
        table: &str,
        column: &str,
        plaintext: &str,
        deterministic: bool,
        downcase: bool,
    ) -> Result<String, String> {
        let guard = KEYS
            .get()
            .ok_or_else(|| "record encryption keys not initialized".to_string())?
            .read()
            .map_err(|_| "encryption key lock poisoned".to_string())?;
        let keys = guard
            .as_ref()
            .ok_or_else(|| "record encryption keys not initialized".to_string())?;
        let norm = zeroize::Zeroizing::new(if downcase { plaintext.to_lowercase() } else { plaintext.to_string() });
        let aad_str = format!("{table}.{column}:v1:{}", if deterministic { "det" } else { "rnd" });
        let mut nonce_bytes = [0u8; 12];
        if deterministic {
            let hkey = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &keys.det_nonce_key);
            let mut ctx = ring::hmac::Context::with_key(&hkey);
            ctx.update(&(aad_str.len() as u64).to_be_bytes());
            ctx.update(aad_str.as_bytes());
            ctx.update(norm.as_bytes());
            let tag = ctx.sign();
            nonce_bytes.copy_from_slice(&tag.as_ref()[..12]);
        } else {
            use ring::rand::SecureRandom as _;
            ring::rand::SystemRandom::new()
                .fill(&mut nonce_bytes)
                .map_err(|_| "CSPRNG failure".to_string())?;
        }
        let raw_key = if deterministic { &keys.deterministic } else { &keys.primary };
        let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, raw_key)
            .map_err(|_| "invalid AES-256-GCM key".to_string())?;
        let sealing = ring::aead::LessSafeKey::new(unbound);
        let mut buf = zeroize::Zeroizing::new(norm.as_bytes().to_vec());
        sealing
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce_bytes),
                ring::aead::Aad::from(aad_str.as_bytes()),
                &mut *buf,
            )
            .map_err(|_| "AEAD encryption failed".to_string())?;
        let mut combined = Vec::with_capacity(12 + buf.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&buf);
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &combined);
        Ok(format!("{ENVELOPE_PREFIX}{encoded}"))
    }

    pub fn decrypt_field(
        table: &str,
        column: &str,
        stored: &str,
        deterministic: bool,
        support_unencrypted: bool,
    ) -> Result<String, String> {
        let Some(b64) = stored.strip_prefix(ENVELOPE_PREFIX) else {
            if support_unencrypted {
                return Ok(stored.to_string());
            }
            return Err(format!("encrypted column {table}.{column} is missing envelope prefix"));
        };
        let combined = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b64)
            .map_err(|_| format!("invalid base64 envelope on {table}.{column}"))?;
        if combined.len() < 12 + 16 {
            return Err(format!("truncated ciphertext on {table}.{column}"));
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&combined[..12]);
        let ct_slice = &combined[12..];
        let aad_str = format!("{table}.{column}:v1:{}", if deterministic { "det" } else { "rnd" });
        let guard = KEYS
            .get()
            .ok_or_else(|| "record encryption keys not initialized".to_string())?
            .read()
            .map_err(|_| "encryption key lock poisoned".to_string())?;
        let keys = guard
            .as_ref()
            .ok_or_else(|| "record encryption keys not initialized".to_string())?;
        let (active, prevs) = if deterministic {
            (&keys.deterministic, keys.previous_deterministic.as_slice())
        } else {
            (&keys.primary, keys.previous_primary.as_slice())
        };
        for candidate in std::iter::once(active).chain(prevs.iter()) {
            let Ok(unbound) = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, candidate) else {
                continue;
            };
            let opening = ring::aead::LessSafeKey::new(unbound);
            let mut buf = zeroize::Zeroizing::new(ct_slice.to_vec());
            if let Ok(plain) = opening.open_in_place(
                ring::aead::Nonce::assume_unique_for_key(nonce_bytes),
                ring::aead::Aad::from(aad_str.as_bytes()),
                &mut *buf,
            ) {
                return String::from_utf8(plain.to_vec())
                    .map_err(|_| format!("decrypted {table}.{column} is not valid UTF-8"));
            }
        }
        Err(format!("decryption failed for {table}.{column}"))
    }

    pub fn encrypt_field_opt(
        table: &str,
        column: &str,
        plaintext: Option<&str>,
        deterministic: bool,
        downcase: bool,
    ) -> Result<Option<String>, String> {
        match plaintext {
            None => Ok(None),
            Some(s) => encrypt_field(table, column, s, deterministic, downcase).map(Some),
        }
    }

    pub fn decrypt_field_opt(
        table: &str,
        column: &str,
        stored: Option<&str>,
        deterministic: bool,
        support_unencrypted: bool,
    ) -> Result<Option<String>, String> {
        match stored {
            None => Ok(None),
            Some(s) => decrypt_field(table, column, s, deterministic, support_unencrypted).map(Some),
        }
    }
"##;

const TOKEN_RUNTIME_BODY: &str = r##"    pub fn sha256_hex_prefix(input: &str) -> String {
        let d = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
        let mut out = String::with_capacity(32);
        for b in &d.as_ref()[..16] {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
        }
        out
    }

    pub fn now_epoch_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    fn derive_token_hmac_key(secret: &[u8], model_name: &str, purpose: &str) -> Result<ring::hmac::Key, String> {
        if secret.is_empty() {
            return Err("token secret must not be empty".to_string());
        }
        let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"sokuryu/token_for/v1");
        let prk = salt.extract(secret);
        let info = format!("{}:{model_name}:{}:{purpose}", model_name.len(), purpose.len());
        let info_arr = [info.as_bytes()];
        let okm = prk
            .expand(&info_arr, KeyLen32)
            .map_err(|_| "token HKDF expand failed".to_string())?;
        let mut raw = zeroize::Zeroizing::new([0u8; 32]);
        okm.fill(&mut *raw)
            .map_err(|_| "token HKDF fill failed".to_string())?;
        Ok(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*raw))
    }

    fn sign_token_with_id(
        secret: &[u8], model_name: &str, purpose: &str, id: serde_json::Value, state_str: &str, expires_in_secs: Option<i64>,
    ) -> Result<String, String> {
        let hmac_key = derive_token_hmac_key(secret, model_name, purpose)?;
        let st = sha256_hex_prefix(state_str);
        let exp = expires_in_secs.map(|s| now_epoch_ms().saturating_add(s.saturating_mul(1_000)));
        let payload_json = match exp {
            Some(e) => serde_json::json!({ "id": id, "st": st, "exp": e }).to_string(),
            None => serde_json::json!({ "id": id, "st": st }).to_string(),
        };
        let payload_b64 = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload_json.as_bytes());
        let sig = ring::hmac::sign(&hmac_key, payload_b64.as_bytes());
        let sig_b64 = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, sig.as_ref());
        Ok(format!("sokuryutok1.{payload_b64}.{sig_b64}"))
    }

    fn verify_token_value(
        secret: &[u8], model_name: &str, purpose: &str, token: &str, require_expiry_check: bool,
    ) -> Option<(serde_json::Value, String)> {
        let rest = token.strip_prefix("sokuryutok1.")?;
        let mut parts = rest.split('.');
        let payload_b64 = parts.next()?;
        let sig_b64 = parts.next()?;
        if parts.next().is_some() { return None; }
        let hmac_key = derive_token_hmac_key(secret, model_name, purpose).ok()?;
        let sig_bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, sig_b64).ok()?;
        ring::hmac::verify(&hmac_key, payload_b64.as_bytes(), &sig_bytes).ok()?;
        let payload_bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload_b64).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
        match val.get("exp").filter(|v| !v.is_null()) {
            Some(exp_val) => { if exp_val.as_i64()? <= now_epoch_ms() { return None; } }
            None if require_expiry_check => return None,
            None => {}
        }
        Some((val.get("id")?.clone(), val.get("st")?.as_str()?.to_string()))
    }

    pub fn sign_model_token(secret: &[u8], model_name: &str, purpose: &str, id: i64, state_str: &str, expires_in_secs: Option<i64>) -> Result<String, String> {
        sign_token_with_id(secret, model_name, purpose, serde_json::json!(id), state_str, expires_in_secs)
    }

    pub fn verify_model_token(secret: &[u8], model_name: &str, purpose: &str, token: &str, require_expiry_check: bool) -> Option<(i64, String)> {
        let (id, st) = verify_token_value(secret, model_name, purpose, token, require_expiry_check)?;
        Some((id.as_i64()?, st))
    }

    pub fn sign_model_token_str(secret: &[u8], model_name: &str, purpose: &str, id: &str, state_str: &str, expires_in_secs: Option<i64>) -> Result<String, String> {
        sign_token_with_id(secret, model_name, purpose, serde_json::json!(id), state_str, expires_in_secs)
    }

    pub fn verify_model_token_str(secret: &[u8], model_name: &str, purpose: &str, token: &str, require_expiry_check: bool) -> Option<(String, String)> {
        let (id, st) = verify_token_value(secret, model_name, purpose, token, require_expiry_check)?;
        Some((id.as_str()?.to_string(), st))
    }

    pub fn verify_token_state(actual_state: &str, expected_st_hex: &str) -> bool {
        use subtle::ConstantTimeEq as _;
        let actual = sha256_hex_prefix(actual_state);
        let a = actual.as_bytes();
        let b = expected_st_hex.as_bytes();
        a.len() == b.len() && bool::from(a.ct_eq(b))
    }
"##;

/// Emit `pub mod record_crypto { ... }` when any model declares `encrypts` or `generates_token_for`.
pub fn emit_record_r2b_runtime(ir: &SqlIr, out: &mut String) {
    let has_enc = sql_has_encrypts(ir);
    let has_tok = sql_has_token_generators(ir);
    let has_dig = crate::model_digests::sql_has_digests(ir);
    if !has_enc && !has_tok && !has_dig {
        return;
    }
    let _ = writeln!(out, "#[allow(dead_code)]\npub mod record_crypto {{");
    if has_enc || has_tok {
        let _ = writeln!(out, "    struct KeyLen32;");
        let _ = writeln!(out, "    impl ring::hkdf::KeyType for KeyLen32 {{ fn len(&self) -> usize {{ 32 }} }}\n");
    }
    if has_enc {
        out.push_str(ENCRYPTS_RUNTIME_BODY);
    }
    if has_tok {
        out.push_str(TOKEN_RUNTIME_BODY);
    }
    if has_dig {
        out.push_str(crate::model_digests::DIGESTS_RUNTIME_BODY);
    }
    let _ = writeln!(out, "}}\n");
}

fn field_to_string_expr(col: &str, fields: &[RecordFieldSpec]) -> String {
    let Some(f) = fields.iter().find(|f| f.name == col) else {
        return "String::new()".to_string();
    };
    let rf = rust_field_ident(&f.name);
    match (f.optional, f.ty == ScalarType::String) {
        (false, true) => format!("self.{rf}.clone()"),
        (true, true) => format!("self.{rf}.clone().unwrap_or_default()"),
        (false, false) => format!("self.{rf}.to_string()"),
        (true, false) => format!("self.{rf}.as_ref().map(|_v| _v.to_string()).unwrap_or_default()"),
    }
}

fn lower_token_state_node(
    node: &ruby_prism::Node<'_>,
    block_param: Option<&str>,
    fields: &[RecordFieldSpec],
) -> String {
    if let Some(p) = node.as_parentheses_node() {
        if let Some(stmts) = p.body().and_then(|b| b.as_statements_node()) {
            if let Some(first) = stmts.body().iter().next() {
                return lower_token_state_node(&first, block_param, fields);
            }
        }
        return "String::new()".to_string();
    }
    if let Some(arr) = node.as_array_node() {
        let items: Vec<String> = arr
            .elements()
            .iter()
            .map(|e| lower_token_state_node(&e, block_param, fields))
            .collect();
        return match items.len() {
            0 => "String::new()".to_string(),
            1 => items[0].clone(),
            n => {
                let fmt = vec!["{}"; n].join(r"\x1f");
                format!("format!(\"{fmt}\", {})", items.join(", "))
            }
        };
    }
    if let Some(s) = prism_util::as_string(node) {
        return format!("{}.to_string()", rust_str_lit(&s));
    }
    if let Some(n) = prism_util::as_i64(node) {
        return format!("{n}.to_string()");
    }
    if let Some(interp) = node.as_interpolated_string_node() {
        let mut fmt = String::new();
        let mut args = Vec::new();
        for part in interp.parts().iter() {
            if let Some(sn) = part.as_string_node() {
                let text = String::from_utf8_lossy(sn.unescaped());
                for ch in text.chars() {
                    match ch {
                        '{' => fmt.push_str("{{"),
                        '}' => fmt.push_str("}}"),
                        '\\' => fmt.push_str("\\\\"),
                        '"' => fmt.push_str("\\\""),
                        '\n' => fmt.push_str("\\n"),
                        '\r' => fmt.push_str("\\r"),
                        '\t' => fmt.push_str("\\t"),
                        _ => fmt.push(ch),
                    }
                }
            } else if let Some(emb) = part.as_embedded_statements_node() {
                if let Some(inner) = emb.statements().and_then(|s| s.body().iter().next()) {
                    fmt.push_str("{}");
                    args.push(lower_token_state_node(&inner, block_param, fields));
                }
            }
        }
        return if args.is_empty() {
            format!("\"{fmt}\".to_string()")
        } else {
            format!("format!(\"{fmt}\", {})", args.join(", "))
        };
    }
    let Some(call) = node.as_call_node() else {
        return "String::new()".to_string();
    };
    let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
    let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
    match call.receiver() {
        None => {
            if args.is_empty() && block_param != Some(name.as_str()) {
                field_to_string_expr(&name, fields)
            } else {
                "String::new()".to_string()
            }
        }
        Some(recv) => {
            let is_self = recv.as_self_node().is_some();
            let is_param = block_param.is_some_and(|p| {
                recv.as_local_variable_read_node()
                    .is_some_and(|lv| String::from_utf8_lossy(lv.name().as_slice()) == p)
                    || recv.as_call_node().is_some_and(|c| {
                        c.receiver().is_none()
                            && c.arguments().is_none()
                            && c.block().is_none()
                            && String::from_utf8_lossy(c.name().as_slice()) == p
                    })
            });
            if (is_self || is_param) && args.is_empty() {
                return field_to_string_expr(&name, fields);
            }
            let r_expr = lower_token_state_node(&recv, block_param, fields);
            match (name.as_str(), args.as_slice()) {
                ("last", [arg]) => {
                    let n = prism_util::as_i64(arg).unwrap_or(0).max(0) as usize;
                    format!("{{ let _s = {r_expr}; let _len = _s.chars().count(); _s.chars().skip(_len.saturating_sub({n})).collect::<String>() }}")
                }
                ("first", [arg]) => {
                    let n = prism_util::as_i64(arg).unwrap_or(0).max(0) as usize;
                    format!("{{ let _s = {r_expr}; _s.chars().take({n}).collect::<String>() }}")
                }
                ("downcase", []) => format!("({r_expr}).to_lowercase()"),
                ("upcase", []) => format!("({r_expr}).to_uppercase()"),
                ("strip", []) => format!("({r_expr}).trim().to_string()"),
                ("to_s", []) => r_expr,
                _ => "String::new()".to_string(),
            }
        }
    }
}

fn lower_token_state_expr(
    state_expr: Option<&str>,
    block_param: Option<&str>,
    fields: &[RecordFieldSpec],
) -> String {
    let Some(src) = state_expr.map(str::trim).filter(|s| !s.is_empty()) else {
        return "String::new()".to_string();
    };
    let parsed = ruby_prism::parse(src.as_bytes());
    let Some(prog) = parsed.node().as_program_node() else {
        return "String::new()".to_string();
    };
    let stmts: Vec<_> = prog.statements().body().iter().collect();
    if stmts.len() != 1 {
        return "String::new()".to_string();
    }
    lower_token_state_node(&stmts[0], block_param, fields)
}

fn token_pk_binding(fields: &[RecordFieldSpec]) -> (String, &'static str, &'static str, &'static str) {
    let pk = fields.iter().find(|f| f.name == "id").or_else(|| fields.first());
    let Some(f) = pk else {
        return ("self.id".to_string(), "i64", "sign_model_token", "verify_model_token");
    };
    let rf = rust_field_ident(&f.name);
    match (f.optional, f.ty) {
        (false, ScalarType::I64) => (format!("self.{rf}"), "i64", "sign_model_token", "verify_model_token"),
        (false, ScalarType::I32) => (format!("self.{rf} as i64"), "i64", "sign_model_token", "verify_model_token"),
        (true, ScalarType::I64) => (format!("self.{rf}.unwrap_or(0)"), "i64", "sign_model_token", "verify_model_token"),
        (true, ScalarType::I32) => (format!("self.{rf}.unwrap_or(0) as i64"), "i64", "sign_model_token", "verify_model_token"),
        (false, ScalarType::String) => (format!("self.{rf}.as_str()"), "String", "sign_model_token_str", "verify_model_token_str"),
        (true, ScalarType::String) => (format!("self.{rf}.as_deref().unwrap_or(\"\")"), "String", "sign_model_token_str", "verify_model_token_str"),
        (false, _) => (format!("&self.{rf}.to_string()"), "String", "sign_model_token_str", "verify_model_token_str"),
        (true, _) => (format!("&self.{rf}.as_ref().map(|_v| _v.to_string()).unwrap_or_default()"), "String", "sign_model_token_str", "verify_model_token_str"),
    }
}

/// Emit `token_state_*`, `generate_token_for_*`, `verify_token_for_*`, and `token_state_matches_*` on `impl <Model>`.
pub fn emit_model_token_helpers(model: &ModelSpec, fields: &[RecordFieldSpec], out: &mut String) {
    if model.token_generators.is_empty() {
        return;
    }
    let model_name = model.rust_name();
    let model_lit = rust_str_lit(&model.name);
    let (pk_expr, pk_ret_ty, sign_fn, verify_fn) = token_pk_binding(fields);
    let _ = writeln!(out, "#[allow(dead_code)]\nimpl {model_name} {{");
    for tg in &model.token_generators {
        let suffix = token_purpose_fn_suffix(&tg.purpose);
        let purpose_lit = rust_str_lit(&tg.purpose);
        let state_rust = lower_token_state_expr(tg.state_expr.as_deref(), tg.block_param.as_deref(), fields);
        let exp_expr = match tg.expires_in_secs {
            Some(secs) => format!("Some({secs}_i64)"),
            None => "None".to_string(),
        };
        let req_exp = tg.expires_in_secs.is_some();
        let _ = writeln!(out, "    pub fn token_state_{suffix}(&self) -> String {{");
        let _ = writeln!(out, "        {state_rust}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    pub fn generate_token_for_{suffix}(&self, secret: &[u8]) -> Result<String, String> {{");
        let _ = writeln!(out, "        record_crypto::{sign_fn}(secret, {model_lit}, {purpose_lit}, {pk_expr}, &self.token_state_{suffix}(), {exp_expr})");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    pub fn verify_token_for_{suffix}(secret: &[u8], token: &str) -> Option<({pk_ret_ty}, String)> {{");
        let _ = writeln!(out, "        record_crypto::{verify_fn}(secret, {model_lit}, {purpose_lit}, token, {req_exp})");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    pub fn token_state_matches_{suffix}(&self, expected_state_hash: &str) -> bool {{");
        let _ = writeln!(out, "        record_crypto::verify_token_state(&self.token_state_{suffix}(), expected_state_hash)");
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}\n");
}
