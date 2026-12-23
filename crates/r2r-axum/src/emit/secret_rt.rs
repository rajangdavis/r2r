//! Emission and lowering hooks for `Crypto.ct_eq`, `SecretString`, and `SecretBytes`.

use crate::emit::body::split_call_args;
use crate::emit::body_sql_expr::{lower_expr, Expr, SqlLowerCtx, VarType};
use crate::emit::body_sql_web::lower_string_expr as lower_sql_str;
use crate::emit::body_web::{lower_string_expr as lower_web_str, lower_value_expr, WType, WebCtx};
use crate::emit::cp5c_body::lower_setting_expr;
use crate::ir::{AxumIr, RouteSpec};
use r2r_core::reflect::Effect;
use r2r_core::types::{ScalarType, SecretKind};
use std::collections::BTreeMap;

pub(crate) fn wrap_body_source(src: &str) -> Option<String> {
    let trimmed = src.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("do") || trimmed.starts_with('{') {
        Some(format!("__r2r_route {trimmed}"))
    } else {
        Some(format!("__r2r_route do\n{trimmed}\nend"))
    }
}

struct SecretScan {
    uses_ct_eq: bool,
    uses_secret_types: bool,
    uses_sha256_hex: bool,
}

impl<'pr> ruby_prism::Visit<'pr> for SecretScan {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if let Some(recv) = node.receiver().and_then(|r| r.as_constant_read_node()) {
            let rname = recv.name().as_slice();
            if rname == b"Crypto" && node.name().as_slice() == b"ct_eq" {
                self.uses_ct_eq = true;
            } else if rname == b"Crypto" && node.name().as_slice() == b"sha256_hex" {
                self.uses_sha256_hex = true;
            } else if matches!(rname, b"SecretString" | b"SecretBytes") {
                self.uses_secret_types = true;
            }
        }
        ruby_prism::visit_call_node(self, node);
    }

    fn visit_constant_read_node(&mut self, node: &ruby_prism::ConstantReadNode<'pr>) {
        if matches!(node.name().as_slice(), b"SecretString" | b"SecretBytes") {
            self.uses_secret_types = true;
        }
    }
}

fn scan_source_flags(src: &str) -> (bool, bool, bool) {
    let maybe_ct = src.contains("ct_eq");
    let maybe_sec = src.contains("SecretString") || src.contains("SecretBytes");
    let maybe_sha = src.contains("sha256_hex");
    if !maybe_ct && !maybe_sec && !maybe_sha {
        return (false, false, false);
    }
    let Some(wrapped) = wrap_body_source(src) else {
        return (false, false, false);
    };
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() {
        return (false, false, false);
    }
    let mut scan = SecretScan { uses_ct_eq: false, uses_secret_types: false, uses_sha256_hex: false };
    ruby_prism::Visit::visit(&mut scan, &parsed.node());
    (scan.uses_ct_eq, scan.uses_secret_types, scan.uses_sha256_hex)
}

fn any_ir_body(ir: &AxumIr, mut f: impl FnMut(&str) -> bool) -> bool {
    if ir.routes.iter().any(|r| f(&r.body_source))
        || ir.not_found.as_ref().is_some_and(|r| f(&r.body_source))
        || ir.cp5c.helpers.iter().any(|h| f(&h.body_source))
        || ir.jobs.jobs.iter().any(|j| j.body_source.as_deref().is_some_and(&mut f))
        || ir.packs_cfg.services.iter().any(|s| f(&s.body_source))
    {
        return true;
    }
    if ir.cp5c.route_filters.values().any(|c| {
        f(&c.before_source)
            || f(&c.action_source)
            || c.around_filters.iter().any(|a| f(&a.pre_source) || f(&a.post_source))
            || c.after_sources.iter().any(|s| f(s))
    }) {
        return true;
    }
    ir.sql.models.iter().any(|m| {
        m.methods.iter().any(|mm| f(&mm.body_source))
            || m.callbacks.iter().any(|cb| cb.body_source.as_deref().is_some_and(&mut f))
    })
}

/// Return `true` when any route, filter, helper, model, job, or service in `ir` invokes `Crypto.ct_eq`.
pub(crate) fn ir_uses_ct_eq(ir: &AxumIr) -> bool {
    any_ir_body(ir, |src| scan_source_flags(src).0)
}

/// Return `true` when any route, filter, helper, model, job, or service in `ir` uses `SecretString`/`SecretBytes`.
pub(crate) fn ir_uses_secret_types(ir: &AxumIr) -> bool {
    if ir
        .cp5c
        .helpers
        .iter()
        .any(|h| h.return_secret.is_some() || h.params.iter().any(|p| p.secret.is_some()))
    {
        return true;
    }
    any_ir_body(ir, |src| scan_source_flags(src).1)
}

/// Return `true` when any route, filter, helper, model, job, or service in `ir` invokes `Crypto.sha256_hex`.
pub(crate) fn ir_uses_sha256_hex(ir: &AxumIr) -> bool {
    any_ir_body(ir, |src| scan_source_flags(src).2)
}

/// Fast pre-check for `body_web::should_use_web_lowerer`.
pub(crate) fn body_uses_secret_api(ir: &AxumIr, body: &str) -> bool {
    body.contains("Crypto.ct_eq")
        || body.contains("Crypto.sha256_hex")
        || body.contains("SecretString")
        || body.contains("SecretBytes")
        || ir.cp5c.helpers.iter().any(|h| {
            (h.return_secret.is_some() || h.params.iter().any(|p| p.secret.is_some()))
                && body.contains(&h.name)
        })
}

/// Compute `Effect::Secret` / `Effect::ConstantTime` / `Effect::Crypto` for a source snippet.
pub(crate) fn body_secret_effects(ir: &AxumIr, src: &str) -> Vec<Effect> {
    let (mut ct, mut sec, mut sha) = scan_source_flags(src);
    if !sec {
        sec = ir.settings.iter().any(|s| {
            s.secret
                && (src.contains(&format!("setting(:{})", s.name))
                    || src.contains(&format!("setting :{}", s.name))
                    || src.contains(&format!("settings.{}", s.name)))
        });
    }
    for h in &ir.cp5c.helpers {
        if src.contains(&h.name) {
            let (hct, hsec, hsha) = scan_source_flags(&h.body_source);
            ct |= hct;
            sha |= hsha;
            sec |= hsec || h.return_secret.is_some() || h.params.iter().any(|p| p.secret.is_some());
        }
    }
    let mut out = Vec::new();
    if ct {
        out.push(Effect::Crypto);
        out.push(Effect::Secret);
        out.push(Effect::ConstantTime);
    } else {
        if sha { out.push(Effect::Crypto); }
        if sec { out.push(Effect::Secret); }
    }
    out
}

/// Compute secret and constant-time effects inferred for `route` (including its filter chain).
pub(crate) fn route_secret_effects(ir: &AxumIr, route: &RouteSpec) -> Vec<Effect> {
    let mut effs = Vec::new();
    append_route_secret_effects(ir, route, &mut effs);
    effs
}

/// Append secret and constant-time effects inferred for `route` (including its filter chain).
pub(crate) fn append_route_secret_effects(ir: &AxumIr, route: &RouteSpec, effs: &mut Vec<Effect>) {
    effs.extend(body_secret_effects(ir, &route.body_source));
    let rkey = crate::ir_cp5c::Cp5cConfig::route_key(route.method, &route.path);
    if let Some(ch) = ir.cp5c.route_filters.get(&rkey) {
        effs.extend(body_secret_effects(ir, &ch.before_source));
        effs.extend(body_secret_effects(ir, &ch.action_source));
        for af in &ch.around_filters {
            effs.extend(body_secret_effects(ir, &af.pre_source));
            effs.extend(body_secret_effects(ir, &af.post_source));
        }
        for after in &ch.after_sources {
            effs.extend(body_secret_effects(ir, after));
        }
    }
}

/// Emit `src/secret_rt.rs` containing `ct_eq`, `sha256_hex`, `R2rSecretString`, and `R2rSecretBytes` as needed.
pub(crate) fn emit_secret_rt(uses_ct_eq: bool, uses_secret: bool, uses_sha256_hex: bool) -> String {
    let mut out = String::new();
    out.push_str("// Generated by r2r-axum — constant-time comparison, SHA-256 hex digest, and zeroizing secret types.\n");
    out.push_str("#![forbid(unsafe_code)]\n");
    out.push_str("#![allow(dead_code)]\n\n");
    if uses_ct_eq {
        out.push_str(
            "/// Constant-time byte-slice equality via `subtle::ConstantTimeEq`.\n\
             pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n    \
                 use subtle::ConstantTimeEq;\n    \
                 if a.len() != b.len() {\n        \
                     let _ = a.ct_eq(a);\n        \
                     return false;\n    \
                 }\n    \
                 bool::from(a.ct_eq(b))\n\
             }\n\n",
        );
    }
    if uses_sha256_hex {
        out.push_str(
            "/// Lowercase hexadecimal SHA-256 digest via `sha2::Sha256`.\n\
             pub fn sha256_hex(bytes: &[u8]) -> String {\n    \
                 use ::sha2::Digest as _;\n    \
                 const HEX: &[u8; 16] = b\"0123456789abcdef\";\n    \
                 let digest = ::sha2::Sha256::digest(bytes);\n    \
                 let mut out = String::with_capacity(64);\n    \
                 for b in digest { out.push(HEX[(b >> 4) as usize] as char); out.push(HEX[(b & 0x0f) as usize] as char); }\n    \
                 out\n\
             }\n\n",
        );
    }
    if uses_secret {
        out.push_str(SECRET_TYPES_TEMPLATE);
    }
    out
}

const SECRET_TYPES_TEMPLATE: &str = r#"/// Zeroizing UTF-8 secret wrapper whose `Debug` output is always `"[REDACTED]"`.
#[derive(Clone)]
pub struct R2rSecretString(zeroize::Zeroizing<Vec<u8>>);

impl R2rSecretString {
    pub fn new(v: impl Into<String>) -> Self {
        Self(zeroize::Zeroizing::new(v.into().into_bytes()))
    }
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
    pub fn as_str(&self) -> &str { std::str::from_utf8(&self.0).unwrap_or("") }
    pub fn len(&self) -> usize { self.0.len() }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
}

impl std::fmt::Debug for R2rSecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Zeroizing secret byte buffer whose `Debug` output is always `"[REDACTED]"`.
#[derive(Clone)]
pub struct R2rSecretBytes(zeroize::Zeroizing<Vec<u8>>);

impl R2rSecretBytes {
    pub fn new(v: impl Into<Vec<u8>>) -> Self {
        Self(zeroize::Zeroizing::new(v.into()))
    }
    pub fn from_str_bytes(v: impl Into<String>) -> Self {
        Self(zeroize::Zeroizing::new(v.into().into_bytes()))
    }
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
    pub fn len(&self) -> usize { self.0.len() }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
}

impl std::fmt::Debug for R2rSecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}
"#;

fn web_bytes_expr(ctx: &mut WebCtx<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    let (expr, ty) = lower_value_expr(ctx, node)?;
    match ty {
        WType::SecretStr | WType::SecretBytes | WType::Str => Some(format!("({expr}).as_bytes()")),
        WType::OptStr => Some(format!("({expr}).as_deref().unwrap_or(\"\").as_bytes()")),
        _ => None,
    }
}

/// Lower `Crypto.ct_eq`, `SecretString.new`, `SecretBytes.new`, `settings.<name>`, and secret methods in `body_web`.
pub(crate) fn lower_web_secret_call(
    ctx: &mut WebCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
) -> Option<(String, WType)> {
    if call.block().is_some() {
        return None;
    }
    let recv = call.receiver()?;
    if let Some(rcall) = recv.as_call_node() {
        if rcall.receiver().is_none()
            && rcall.arguments().is_none()
            && rcall.name().as_slice() == b"settings"
            && pos.is_empty()
        {
            let (code, ty) = lower_setting_expr(ctx.ir, cname)?;
            let wty = match ty {
                ScalarType::I64 | ScalarType::I32 => WType::Int,
                ScalarType::Bool => WType::Bool,
                _ => WType::Str,
            };
            return Some((code, wty));
        }
    }
    if let Some(cnst) = recv.as_constant_read_node() {
        return match (cnst.name().as_slice(), cname) {
            (b"Crypto", "ct_eq") if pos.len() == 2 => {
                let a = web_bytes_expr(ctx, &pos[0])?;
                let b = web_bytes_expr(ctx, &pos[1])?;
                Some((format!("crate::secret_rt::ct_eq({a}, {b})"), WType::Bool))
            }
            (b"Crypto", "sha256_hex") if pos.len() == 1 => {
                let a = web_bytes_expr(ctx, &pos[0])?;
                Some((format!("crate::secret_rt::sha256_hex({a})"), WType::Str))
            }
            (b"SecretString", "new") if pos.len() == 1 => {
                let s = lower_web_str(ctx, &pos[0])?;
                Some((format!("crate::secret_rt::R2rSecretString::new({s})"), WType::SecretStr))
            }
            (b"SecretBytes", "new") if pos.len() == 1 => {
                if let Some(arr) = pos[0].as_array_node() {
                    let mut items = Vec::new();
                    for el in arr.elements().iter() {
                        let (e, WType::Int) = lower_value_expr(ctx, &el)? else { return None };
                        items.push(format!("({e}) as u8"));
                    }
                    return Some((
                        format!("crate::secret_rt::R2rSecretBytes::new(vec![{}])", items.join(", ")),
                        WType::SecretBytes,
                    ));
                }
                let s = lower_web_str(ctx, &pos[0])?;
                Some((format!("crate::secret_rt::R2rSecretBytes::from_str_bytes({s})"), WType::SecretBytes))
            }
            _ => None,
        };
    }
    if pos.is_empty() && matches!(cname, "length" | "size" | "bytesize" | "empty?") {
        let (rexpr, rty) = lower_value_expr(ctx, &recv)?;
        if matches!(rty, WType::SecretStr | WType::SecretBytes) {
            return match cname {
                "empty?" => Some((format!("({rexpr}).is_empty()"), WType::Bool)),
                _ => Some((format!("(({rexpr}).len() as i64)"), WType::Int)),
            };
        }
    }
    None
}

/// Lower `password_hash(sec)` and `password_verify(sec, hash)` when `sec` is `WType::Secret*` in `body_web`.
pub(crate) fn lower_web_secret_password(
    ctx: &mut WebCtx<'_>,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
) -> Option<(String, WType)> {
    match cname {
        "password_hash" if pos.len() == 1 => {
            let (expr, ty) = lower_value_expr(ctx, &pos[0])?;
            if !matches!(ty, WType::SecretStr | WType::SecretBytes) {
                return None;
            }
            Some((
                format!(
                    "crate::auth::hash_password_default(std::str::from_utf8(({expr}).as_bytes()).unwrap_or(\"\")).unwrap_or_default()"
                ),
                WType::Str,
            ))
        }
        "password_verify" if pos.len() == 2 => {
            let (expr, ty) = lower_value_expr(ctx, &pos[0])?;
            if !matches!(ty, WType::SecretStr | WType::SecretBytes) {
                return None;
            }
            let hash = lower_web_str(ctx, &pos[1])?;
            Some((format!("crate::auth::verify_password(({expr}).as_bytes(), &{hash})"), WType::Bool))
        }
        _ => None,
    }
}

fn sql_bytes_expr(
    ctx: &mut SqlLowerCtx<'_>,
    node: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<String> {
    let e = lower_expr(ctx, node, env)?;
    match e.ty {
        VarType::Secret(_) | VarType::Scalar(ScalarType::String) => {
            Some(format!("({}).as_bytes()", e.code))
        }
        VarType::OptScalar(ScalarType::String) => {
            Some(format!("({}).as_deref().unwrap_or(\"\").as_bytes()", e.code))
        }
        VarType::OptSecret(_) => {
            Some(format!("({}).as_ref().map(|__s| __s.as_bytes()).unwrap_or(&[])", e.code))
        }
        _ => None,
    }
}

/// Lower `Crypto.ct_eq`, `SecretString.new`, `SecretBytes.new`, `settings.<name>`, and `password_*` in SQL bodies.
pub(crate) fn try_lower_sql_secret_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.block().is_some() {
        return None;
    }
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let (pos, kw) = split_call_args(call)?;
    if !kw.is_empty() {
        return None;
    }
    if call.receiver().is_none() {
        return match cname {
            "password_hash" if pos.len() == 1 => {
                let e = lower_expr(ctx, &pos[0], env)?;
                let arg = match e.ty {
                    VarType::Secret(_) => format!("std::str::from_utf8(({}).as_bytes()).unwrap_or(\"\")", e.code),
                    VarType::Scalar(ScalarType::String) => format!("AsRef::<str>::as_ref(&({}))", e.code),
                    _ => return None,
                };
                Some(Expr {
                    code: format!("crate::auth::hash_password_default({arg}).unwrap_or_default()"),
                    ty: VarType::Scalar(ScalarType::String),
                    is_str_lit: false,
                })
            }
            "password_verify" if pos.len() == 2 => {
                let a = sql_bytes_expr(ctx, &pos[0], env)?;
                let h = lower_sql_str(ctx, &pos[1], env)?;
                Some(Expr {
                    code: format!("crate::auth::verify_password({a}, &({h}))"),
                    ty: VarType::Scalar(ScalarType::Bool),
                    is_str_lit: false,
                })
            }
            _ => None,
        };
    }
    let recv = call.receiver()?;
    if let Some(rcall) = recv.as_call_node() {
        if rcall.receiver().is_none()
            && rcall.arguments().is_none()
            && rcall.name().as_slice() == b"settings"
            && pos.is_empty()
        {
            let (code, ty) = lower_setting_expr(ctx.ir, cname)?;
            return Some(Expr { code, ty: VarType::Scalar(ty), is_str_lit: false });
        }
    }
    let cnst = recv.as_constant_read_node()?;
    match (cnst.name().as_slice(), cname) {
        (b"Crypto", "ct_eq") if pos.len() == 2 => {
            let a = sql_bytes_expr(ctx, &pos[0], env)?;
            let b = sql_bytes_expr(ctx, &pos[1], env)?;
            Some(Expr {
                code: format!("crate::secret_rt::ct_eq({a}, {b})"),
                ty: VarType::Scalar(ScalarType::Bool),
                is_str_lit: false,
            })
        }
        (b"Crypto", "sha256_hex") if pos.len() == 1 => {
            let a = sql_bytes_expr(ctx, &pos[0], env)?;
            Some(Expr {
                code: format!("crate::secret_rt::sha256_hex({a})"),
                ty: VarType::Scalar(ScalarType::String),
                is_str_lit: false,
            })
        }
        (b"SecretString", "new") if pos.len() == 1 => {
            let s = lower_sql_str(ctx, &pos[0], env)?;
            Some(Expr {
                code: format!("crate::secret_rt::R2rSecretString::new({s})"),
                ty: VarType::Secret(SecretKind::String),
                is_str_lit: false,
            })
        }
        (b"SecretBytes", "new") if pos.len() == 1 => {
            if let Some(arr) = pos[0].as_array_node() {
                let mut items = Vec::new();
                for el in arr.elements().iter() {
                    let e = lower_expr(ctx, &el, env)?;
                    if !matches!(e.ty, VarType::Scalar(ScalarType::I64 | ScalarType::I32) | VarType::U64) {
                        return None;
                    }
                    items.push(format!("({}) as u8", e.code));
                }
                return Some(Expr {
                    code: format!("crate::secret_rt::R2rSecretBytes::new(vec![{}])", items.join(", ")),
                    ty: VarType::Secret(SecretKind::Bytes),
                    is_str_lit: false,
                });
            }
            let s = lower_sql_str(ctx, &pos[0], env)?;
            Some(Expr {
                code: format!("crate::secret_rt::R2rSecretBytes::from_str_bytes({s})"),
                ty: VarType::Secret(SecretKind::Bytes),
                is_str_lit: false,
            })
        }
        _ => None,
    }
}

/// Lower `.length`, `.size`, `.bytesize`, `.empty?`, `.nil?`, `.present?` on `VarType::Secret*`.
pub(crate) fn try_lower_sql_secret_method(
    recv: &Expr,
    op: &str,
    call: &ruby_prism::CallNode<'_>,
) -> Option<Expr> {
    if call.arguments().is_some() || call.block().is_some() {
        return None;
    }
    match &recv.ty {
        VarType::Secret(_) => match op {
            "length" | "size" | "bytesize" => Some(Expr {
                code: format!("(({}).len() as i64)", recv.code),
                ty: VarType::Scalar(ScalarType::I64),
                is_str_lit: false,
            }),
            "empty?" => Some(Expr {
                code: format!("({}).is_empty()", recv.code),
                ty: VarType::Scalar(ScalarType::Bool),
                is_str_lit: false,
            }),
            "nil?" => Some(Expr {
                code: "false".to_string(),
                ty: VarType::Scalar(ScalarType::Bool),
                is_str_lit: false,
            }),
            _ => None,
        },
        VarType::OptSecret(_) => match op {
            "nil?" => Some(Expr {
                code: format!("({}).is_none()", recv.code),
                ty: VarType::Scalar(ScalarType::Bool),
                is_str_lit: false,
            }),
            "present?" => Some(Expr {
                code: format!("({}).is_some()", recv.code),
                ty: VarType::Scalar(ScalarType::Bool),
                is_str_lit: false,
            }),
            _ => None,
        },
        _ => None,
    }
}
