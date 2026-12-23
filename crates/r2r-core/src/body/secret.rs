use crate::body::control::strip_single_outer_parens;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::{CompileError, Diagnostic};
use crate::domain::BodyExtension;
use crate::prism_util;
use crate::types::{ScalarType, Type};
use r2r_zero::EffectMask;
use std::collections::{BTreeMap, BTreeSet};

const SECRET_METHODS: &[&str] = &["length", "size", "bytesize", "empty?"];

pub(super) fn append_secret_runtime(tags: &BTreeSet<String>, out: &mut String) {
    if tags.contains("secret_types") {
        out.push_str(SECRET_TYPES_RUNTIME);
    }
    if tags.contains("crypto_ct_eq") {
        out.push_str(CRYPTO_CT_EQ_RUNTIME);
    }
}

const SECRET_TYPES_RUNTIME: &str = r#"
#[allow(dead_code)]
#[derive(Clone)]
pub struct R2rSecretString(Vec<u8>);

impl R2rSecretString {
    #[allow(dead_code)]
    pub fn new(v: impl Into<String>) -> Self {
        Self(v.into().into_bytes())
    }

    #[allow(dead_code)]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for R2rSecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for R2rSecretString {
    fn drop(&mut self) {
        let cap = self.0.capacity();
        self.0.resize(cap, 0u8);
        for b in &mut self.0 {
            *b = std::hint::black_box(0u8);
        }
        let _ = std::hint::black_box(self.0.as_slice());
    }
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct R2rSecretBytes(Vec<u8>);

impl R2rSecretBytes {
    #[allow(dead_code)]
    pub fn new(v: impl Into<Vec<u8>>) -> Self {
        Self(v.into())
    }

    #[allow(dead_code)]
    pub fn from_str_bytes(v: impl Into<String>) -> Self {
        Self(v.into().into_bytes())
    }

    #[allow(dead_code)]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for R2rSecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for R2rSecretBytes {
    fn drop(&mut self) {
        let cap = self.0.capacity();
        self.0.resize(cap, 0u8);
        for b in &mut self.0 {
            *b = std::hint::black_box(0u8);
        }
        let _ = std::hint::black_box(self.0.as_slice());
    }
}
"#;

const CRYPTO_CT_EQ_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_crypto_ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: usize = a.len() ^ b.len();
    let mut i = 0usize;
    while i < max_len {
        let ab = a.get(i).copied().unwrap_or(0u8);
        let bb = b.get(i).copied().unwrap_or(0u8);
        diff |= std::hint::black_box((ab ^ bb) as usize);
        i += 1;
    }
    std::hint::black_box(diff) == 0
}
"#;

fn is_opt_secret(ty: &Type) -> bool {
    matches!(ty, Type::Opt(inner) if inner.is_secret())
}

fn ct_eq_bytes_expr(expr: &LoweredExpr) -> String {
    if expr.str_lit.is_some() {
        format!("({}).as_bytes()", expr.as_str_ref())
    } else {
        format!("({}).as_bytes()", strip_single_outer_parens(&expr.code))
    }
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn secret_leak_err(
        &self,
        loc: &ruby_prism::Location<'_>,
        message: impl Into<String>,
    ) -> CompileError {
        let (start, end) = prism_util::loc_byte_range(self.config.source, loc);
        Diagnostic::bad(
            self.config.path,
            self.config.source,
            start,
            end,
            "E-SECRET-LEAK",
            message,
            None,
            std::iter::empty::<&str>(),
        )
    }

    pub(super) fn check_secret_binary_op(
        &self,
        loc: &ruby_prism::Location<'_>,
        op: &str,
        lhs: &Type,
        rhs: &Type,
    ) -> Result<(), CompileError> {
        if op == "+" {
            if lhs.is_secret() || rhs.is_secret() || is_opt_secret(lhs) || is_opt_secret(rhs) {
                return Err(self.secret_leak_err(
                    loc,
                    "cannot concatenate secret value with `+`",
                ));
            }
            return Ok(());
        }
        if !matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=") {
            return Ok(());
        }
        let opt_non_nil =
            (is_opt_secret(lhs) && *rhs != Type::Nil) || (is_opt_secret(rhs) && *lhs != Type::Nil);
        if lhs.is_secret() || rhs.is_secret() || opt_non_nil {
            return Err(self.secret_leak_err(
                loc,
                format!("cannot compare secret value with `{op}`; use `Crypto.ct_eq(a, b)` instead"),
            ));
        }
        Ok(())
    }

    pub(super) fn check_secret_interp(
        &self,
        loc: &ruby_prism::Location<'_>,
        ty: &Type,
    ) -> Result<(), CompileError> {
        if ty.is_secret() || is_opt_secret(ty) {
            return Err(self.secret_leak_err(
                loc,
                "cannot interpolate secret value into a string",
            ));
        }
        Ok(())
    }

    pub(super) fn check_secret_cond(
        &self,
        loc: &ruby_prism::Location<'_>,
        ty: &Type,
        op_label: &str,
    ) -> Result<(), CompileError> {
        if ty.is_secret() || is_opt_secret(ty) {
            return Err(self.secret_leak_err(
                loc,
                format!("cannot branch or take boolean condition on secret value in `{op_label}`"),
            ));
        }
        Ok(())
    }

    pub(super) fn check_secret_log_arg(
        &self,
        loc: &ruby_prism::Location<'_>,
        ty: &Type,
        label: &str,
    ) -> Result<(), CompileError> {
        if ty.is_secret() || is_opt_secret(ty) {
            return Err(self.secret_leak_err(
                loc,
                format!("cannot log or print secret value via `{label}`"),
            ));
        }
        Ok(())
    }

    pub(super) fn check_bare_log_secret_leak(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<(), CompileError> {
        if !matches!(name, "puts" | "print" | "p")
            || self.config.helpers.contains_key(name)
            || self.config.externs.contains_key(name)
        {
            return Ok(());
        }
        if let Some(args) = call.arguments() {
            for arg in args.arguments().iter() {
                match self.lower_expr(&arg, env, None) {
                    Ok(expr) => self.check_secret_log_arg(&arg.location(), &expr.ty, name)?,
                    Err(e)
                        if e.diagnostics
                            .iter()
                            .any(|d| d.code.as_deref() == Some("E-SECRET-LEAK")) =>
                    {
                        return Err(e);
                    }
                    Err(_) => {}
                }
            }
        }
        Ok(())
    }

    pub(super) fn lower_secret_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        const_name: &str,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if name != "new" {
            return Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `{const_name}`"),
                name,
                ["new"],
            ));
        }
        let label = format!("{const_name}.new");
        let args = self.stdlib_pos_args(call, &label, 1)?;
        if const_name == "SecretString" {
            let expr = self.lower_expr(&args[0], env, Some(&Type::string()))?;
            if expr.ty == Type::string()
                || matches!(expr.ty, Type::Enum { scalar: ScalarType::String, .. })
            {
                self.mark_effect(EffectMask::SECRET);
                self.require_runtime("secret_types");
                return Ok(LoweredExpr::new(
                    format!("R2rSecretString::new({})", expr.as_str_ref()),
                    Type::secret_string(),
                    true,
                ));
            }
            return Err(self.bad(
                &args[0].location(),
                format!("`SecretString.new` expects `String`, got `{}`", expr.ty.rust_type()),
            ));
        }
        let expected_hint = args[0]
            .as_array_node()
            .map(|_| Type::list(Type::i64()));
        let expr = self.lower_expr(&args[0], env, expected_hint.as_ref())?;
        if expr.ty == Type::string()
            || matches!(expr.ty, Type::Enum { scalar: ScalarType::String, .. })
        {
            self.mark_effect(EffectMask::SECRET);
            self.require_runtime("secret_types");
            return Ok(LoweredExpr::new(
                format!("R2rSecretBytes::from_str_bytes({})", expr.as_str_ref()),
                Type::secret_bytes(),
                true,
            ));
        }
        if expr.ty == Type::list(Type::i64()) {
            self.mark_effect(EffectMask::SECRET);
            self.require_runtime("secret_types");
            let inner = strip_single_outer_parens(&expr.code);
            return Ok(LoweredExpr::new(
                format!("R2rSecretBytes::new(({inner}).iter().map(|&__b| __b as u8).collect::<Vec<u8>>())"),
                Type::secret_bytes(),
                true,
            ));
        }
        Err(self.bad(
            &args[0].location(),
            format!(
                "`SecretBytes.new` expects `String` or `Vec<i64>`, got `{}`",
                expr.ty.rust_type()
            ),
        ))
    }

    pub(super) fn lower_crypto_ct_eq(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let args = self.stdlib_pos_args(call, "Crypto.ct_eq", 2)?;
        let a = self.lower_expr(&args[0], env, None)?;
        if !a.ty.is_secret() && a.ty != Type::string() {
            return Err(self.bad(
                &args[0].location(),
                format!("`Crypto.ct_eq` expects `String` or secret type, got `{}`", a.ty.rust_type()),
            ));
        }
        let b = self.lower_expr(&args[1], env, None)?;
        if !b.ty.is_secret() && b.ty != Type::string() {
            return Err(self.bad(
                &args[1].location(),
                format!("`Crypto.ct_eq` expects `String` or secret type, got `{}`", b.ty.rust_type()),
            ));
        }
        self.mark_effect(EffectMask::CRYPTO.union(EffectMask::SECRET).union(EffectMask::CONSTANT_TIME));
        self.require_runtime("crypto_ct_eq");
        Ok(LoweredExpr::new(
            format!("r2r_crypto_ct_eq({}, {})", ct_eq_bytes_expr(&a), ct_eq_bytes_expr(&b)),
            Type::bool(),
            true,
        ))
    }

    pub(super) fn lower_secret_method(
        &self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        let r = recv.wrap();
        match name {
            "to_s" | "inspect" => Err(self.secret_leak_err(
                &loc,
                format!("cannot convert secret value with `.{name}`: secrets must not be formatted or serialized"),
            )),
            "length" | "size" | "bytesize" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("({r}.len() as i64)"), Type::i64(), true))
            }
            "empty?" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(format!("{r}.is_empty()"), Type::bool(), true))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `{}`", recv.ty.rust_type()),
                name,
                SECRET_METHODS.iter().copied(),
            )),
        }
    }
}
