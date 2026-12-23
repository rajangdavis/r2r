use crate::body::{
    body_err_code, extract_block_param_names, parse_i128_node, strip_outer_parens, Lowerer,
};
use crate::body_expr::ExprOut;
use crate::ir::{is_valid_rust_ident, to_screaming_snake_case};
use crate::secret_check::{crypto_byte_arg, format_ct_eq_call, BodyEnv, VarInfo};
use r2r_core::r2r_zero::EffectMask;
use r2r_core::CompileError;

pub(crate) const BITFLAGS_BINARY_METHODS: &[&str] = &[
    "contains",
    "intersects",
    "union",
    "intersect",
];

pub(crate) const CAST_METHODS: &[(&str, &str, bool)] = &[
    ("to_u8", "u8", false),
    ("to_u16", "u16", false),
    ("to_u32", "u32", false),
    ("to_u64", "u64", false),
    ("to_i32", "i32", false),
    ("to_i64", "i64", false),
    ("to_usize", "usize", false),
    ("to_f32", "f32", true),
    ("to_f64", "f64", true),
];

pub(crate) fn format_cast_code(expr: &ExprOut, target: &str) -> String {
    let inner = strip_outer_parens(&expr.code);
    if is_cast_primary(inner) {
        format!("{inner} as {target}")
    } else {
        format!("({inner}) as {target}")
    }
}

fn is_cast_primary(s: &str) -> bool {
    if s.is_empty() || s.starts_with('-') || s.starts_with('!') {
        return false;
    }
    let mut depth = 0usize;
    for ch in s.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            c if depth == 0 && c.is_ascii_whitespace() => return false,
            _ => {}
        }
    }
    depth == 0
}

impl<'a> Lowerer<'a> {
    pub(crate) fn lower_math_call(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        name: &str,
        args: &[ruby_prism::Node<'_>],
        env: &BodyEnv,
    ) -> Result<ExprOut, CompileError> {
        if !self.ctx.ir.allow_float {
            return Err(body_err_code(
                self.ctx.path,
                self.ctx.source,
                self.ctx.index,
                &call.location(),
                "E-ZERO-NO-FLOAT",
                format!("`Math.{name}` requires `set :float, :allow`"),
            ));
        }
        match (name, args.len()) {
            ("sin" | "cos" | "sqrt" | "abs", 1) => {
                self.uses_math = true;
                let a = self.lower_expr(&args[0], env)?;
                Ok(ExprOut::plain(
                    format!("__r2r_math::{name}({})", format_cast_code(&a, "f64")),
                    true,
                ))
            }
            ("atan2", 2) => {
                self.uses_math = true;
                let y = self.lower_expr(&args[0], env)?;
                let x = self.lower_expr(&args[1], env)?;
                Ok(ExprOut::plain(
                    format!(
                        "__r2r_math::atan2({}, {})",
                        format_cast_code(&y, "f64"),
                        format_cast_code(&x, "f64")
                    ),
                    true,
                ))
            }
            _ => Err(self.err(&call.location(), format!("unsupported `Math.{name}` call in Zero-Core body"))),
        }
    }

    pub(crate) fn lower_secret_bytes_call(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        name: &str,
        args: &[ruby_prism::Node<'_>],
        env: &BodyEnv,
    ) -> Result<ExprOut, CompileError> {
        if name != "new" || args.len() != 1 {
            return Err(self.err(&call.location(), format!("unsupported `SecretBytes.{name}` call in Zero-Core body")));
        }
        let arg = self.lower_expr(&args[0], env)?;
        self.uses_secret = true;
        self.uses_crypto = true;
        self.effect_mask |= EffectMask::SECRET.bits();
        let inner = if arg.is_secret {
            format!("*{}.as_bytes()", arg.wrap())
        } else {
            strip_outer_parens(&arg.code).to_string()
        };
        Ok(ExprOut::secret(format!("R2rZeroSecretBytes::new({inner})"), arg.bytes_len))
    }

    pub(crate) fn lower_crypto_call(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        name: &str,
        args: &[ruby_prism::Node<'_>],
        env: &BodyEnv,
    ) -> Result<ExprOut, CompileError> {
        match (name, args.len()) {
            ("ct_eq", 2) => {
                self.uses_crypto = true;
                self.effect_mask |= EffectMask::CRYPTO.union(EffectMask::SECRET).union(EffectMask::CONSTANT_TIME).bits();
                let a = self.lower_expr(&args[0], env)?;
                let b = self.lower_expr(&args[1], env)?;
                let code = format_ct_eq_call(&a.code, a.atomic, a.is_secret, a.bytes_len, &b.code, b.atomic, b.is_secret, b.bytes_len);
                Ok(ExprOut::plain(code, true))
            }
            ("sha256", 1) => {
                self.uses_crypto = true;
                self.effect_mask |= EffectMask::CRYPTO.bits();
                let msg = self.lower_expr(&args[0], env)?;
                if msg.is_secret {
                    self.effect_mask |= EffectMask::SECRET.bits();
                }
                let arg = crypto_byte_arg(&msg.code, msg.atomic, msg.is_secret);
                Ok(ExprOut { code: format!("__r2r_crypto::sha256({arg})"), state_ty: None, is_option: false, atomic: true, is_secret: false, bytes_len: Some(32) })
            }
            ("hmac_sha256", 2) => {
                self.uses_crypto = true;
                self.effect_mask |= EffectMask::CRYPTO.bits();
                let k = self.lower_expr(&args[0], env)?;
                let msg = self.lower_expr(&args[1], env)?;
                if k.is_secret || msg.is_secret {
                    self.effect_mask |= EffectMask::SECRET.bits();
                }
                let ka = crypto_byte_arg(&k.code, k.atomic, k.is_secret);
                let ma = crypto_byte_arg(&msg.code, msg.atomic, msg.is_secret);
                Ok(ExprOut { code: format!("__r2r_crypto::hmac_sha256({ka}, {ma})"), state_ty: None, is_option: false, atomic: true, is_secret: false, bytes_len: Some(32) })
            }
            _ => Err(self.err(&call.location(), format!("unsupported `Crypto.{name}` call in Zero-Core body"))),
        }
    }

    pub(crate) fn lower_bitflags_const_path(
        &self,
        cp: &ruby_prism::ConstantPathNode<'_>,
        bf_name: &str,
        flag_raw: &str,
    ) -> Option<Result<ExprOut, CompileError>> {
        let bf = self.ctx.ir.bitflags.iter().find(|b| b.name == bf_name)?;
        let upper = to_screaming_snake_case(flag_raw);
        if matches!(upper.as_str(), "EMPTY" | "ALL")
            || bf.flags.iter().any(|f| to_screaming_snake_case(&f.name) == upper)
        {
            Some(Ok(ExprOut::plain(format!("{bf_name}::{upper}"), true)))
        } else {
            Some(Err(self.err(&cp.location(), format!("unknown flag `{flag_raw}` on bitflags `{bf_name}`"))))
        }
    }

    pub(crate) fn lower_fold(
        &mut self,
        call: &ruby_prism::CallNode<'_>,
        env: &BodyEnv,
    ) -> Result<ExprOut, CompileError> {
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.err(&call.location(), "`fold` requires a block"));
        };
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if args.len() != 1 {
            return Err(self.err(&call.location(), "`fold` expects exactly 1 initial accumulator argument"));
        }
        let Some(recv_node) = call.receiver() else {
            return Err(self.err(&call.location(), "`fold` requires a constant range receiver"));
        };
        let range = unwrap_range_node(&recv_node).ok_or_else(|| {
            self.err(&recv_node.location(), "`fold` requires a compile-time integer range receiver `(lo...hi)` or `(lo..hi)`")
        })?;
        let (Some(left), Some(right)) = (range.left(), range.right()) else {
            return Err(self.err(&range.location(), "`fold` range requires both lower and upper literal bounds"));
        };
        let (Some(lo), Some(hi)) = (parse_i128_node(&left), parse_i128_node(&right)) else {
            return Err(self.err(&range.location(), "`fold` range bounds must be compile-time integer literals"));
        };
        let exclude_end = range.operator_loc().as_slice() == b"...";
        let max_hi = if exclude_end { i128::from(u32::MAX) } else { i128::from(u32::MAX) - 1 };
        if lo < 0 || hi < lo || hi > max_hi {
            return Err(body_err_code(
                self.ctx.path,
                self.ctx.source,
                self.ctx.index,
                &range.location(),
                "E-ZERO-BAD-BOUNDS",
                format!("invalid `fold` range bounds ({lo}..{hi}); requires 0 <= lo <= hi <= {max_hi}"),
            ));
        }
        let count = if exclude_end { hi - lo } else { hi - lo + 1 };
        if count > 4096 {
            return Err(body_err_code(
                self.ctx.path,
                self.ctx.source,
                self.ctx.index,
                &range.location(),
                "E-ZERO-BAD-BOUNDS",
                format!("`fold` iteration count ({count}) exceeds maximum of 4096"),
            ));
        }
        let bparams = extract_block_param_names(self.ctx.path, self.ctx.source, self.ctx.index, &blk)?;
        if bparams.len() != 2 || !is_valid_rust_ident(&bparams[0]) || !is_valid_rust_ident(&bparams[1]) || bparams[0] == bparams[1] {
            return Err(self.err(&blk.location(), "`fold` block expects two distinct valid parameter names `|acc, i|`"));
        }
        let acc_name = &bparams[0];
        let idx_name = &bparams[1];
        let init = self.lower_expr(&args[0], env)?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.err(&blk.location(), "empty `fold` block"));
        };
        let saved_locals = self.declared_locals.clone();
        let saved_mutated = self.mutated.clone();
        let mut inner_env = env.clone();
        inner_env.insert(acc_name.clone(), VarInfo { state_ty: init.state_ty.clone(), is_secret: init.is_secret, bytes_len: init.bytes_len });
        inner_env.insert(idx_name.clone(), VarInfo::default());
        self.declared_locals.insert(acc_name.clone());
        self.declared_locals.insert(idx_name.clone());
        self.mutated.insert(acc_name.clone());
        let (mut body_code, mut body_sec, mut body_len) = self.lower_stmts_value_meta(&stmts, &mut inner_env)?;
        if !init.is_secret && body_sec {
            self.declared_locals = saved_locals.clone();
            self.mutated = saved_mutated.clone();
            let mut retry_env = env.clone();
            retry_env.insert(acc_name.clone(), VarInfo { state_ty: init.state_ty.clone(), is_secret: true, bytes_len: init.bytes_len.or(body_len) });
            retry_env.insert(idx_name.clone(), VarInfo::default());
            self.declared_locals.insert(acc_name.clone());
            self.declared_locals.insert(idx_name.clone());
            self.mutated.insert(acc_name.clone());
            (body_code, body_sec, body_len) = self.lower_stmts_value_meta(&stmts, &mut retry_env)?;
        }
        self.declared_locals = saved_locals;
        self.mutated = saved_mutated;
        let cmp = if exclude_end { "<" } else { "<=" };
        let update = if body_code.contains('\n') {
            let indented = body_code
                .lines()
                .map(|l| format!("            {l}"))
                .collect::<Vec<_>>()
                .join("\n");
            format!("{acc_name} = {{\n{indented}\n        }};")
        } else {
            format!("{acc_name} = {body_code};")
        };
        let code = format!(
            "{{\n    let mut {acc_name} = {};\n    let mut {idx_name}: usize = {lo}usize;\n    while {idx_name} {cmp} {hi}usize {{\n        {update}\n        {idx_name} += 1;\n    }}\n    {acc_name}\n}}",
            strip_outer_parens(&init.code)
        );
        Ok(ExprOut { code, state_ty: init.state_ty, is_option: false, atomic: true, is_secret: init.is_secret || body_sec, bytes_len: init.bytes_len.or(body_len) })
    }
}

fn unwrap_range_node<'a>(node: &ruby_prism::Node<'a>) -> Option<ruby_prism::RangeNode<'a>> {
    if let Some(r) = node.as_range_node() {
        return Some(r);
    }
    if let Some(parens) = node.as_parentheses_node() {
        let stmts = parens.body()?.as_statements_node()?;
        let items: Vec<_> = stmts.body().iter().collect();
        if items.len() == 1 {
            return unwrap_range_node(&items[0]);
        }
    }
    None
}
