use crate::body::calls::split_call_args;
use crate::body::control::strip_single_outer_parens;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{ScalarType, Type};
use r2r_zero::EffectMask;
use std::collections::BTreeMap;

const FS_METHODS: &[&str] = &[
    "read", "read!", "write", "write!", "write_bytes", "write_bytes!", "mkdir_p", "mkdir_p!",
    "remove_dir_all", "remove_dir_all!", "read_dir", "read_dir!",
    "walk_files", "walk_files!", "exists?", "is_dir?", "is_file?",
    "canonicalize", "canonicalize!", "file_size", "file_size!", "is_symlink?",
    "remove_file", "remove_file!", "rename", "rename!", "mtime_ms", "mtime_ms!",
    "copy", "copy!", "read_link", "read_link!", "stat", "stat!", "lstat", "lstat!",
];
const PATH_METHODS: &[&str] = &[
    "join", "parent", "file_name", "file_stem", "extension",
    "strip_prefix", "starts_with?", "contained_join", "contained_join!",
];
const ENV_METHODS: &[&str] = &["get", "get_or", "temp_dir", "current_dir", "current_dir!", "pid"];
const CRYPTO_METHODS: &[&str] = &[
    "sha256_hex", "hex_encode", "random_hex", "random_hex!", "ct_eq",
    "aes256_gcm_encrypt", "aes256_gcm_encrypt!", "aes256_gcm_decrypt", "aes256_gcm_decrypt!",
];
const TIME_METHODS: &[&str] = &["now_ms", "elapsed_ms", "sleep_ms", "sleep"];
const BASE64_METHODS: &[&str] = &["encode", "decode", "decode!"];
const STDIN_METHODS: &[&str] = &["read_all", "read_all!", "read_line", "read_line!", "each_line!"];
const IO_METHODS: &[&str] = &["print", "puts", "eprintln", "buffered", "tty?", "flush"];

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn stdlib_pos_args(
        &self,
        call: &ruby_prism::CallNode<'a>,
        label: &str,
        expected: usize,
    ) -> Result<Vec<ruby_prism::Node<'a>>, CompileError> {
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), format!("`{label}` does not accept a block")));
        }
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.bad(&loc, format!("`{label}` does not accept keyword arguments")));
        }
        if pos.len() != expected {
            return Err(self.bad(
                &loc,
                format!("`{label}` expects {expected} argument(s), got {}", pos.len()),
            ));
        }
        Ok(pos)
    }

    pub(super) fn lower_str_arg(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        if let Some(s) = self.try_lower_fs_entry_str_ref(node, env)? { return Ok(s); }
        let expr = self.lower_expr(node, env, Some(&Type::string()))?;
        if expr.ty == Type::string() || matches!(expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            Ok(expr.as_str_ref())
        } else {
            Err(self.bad(
                &node.location(),
                format!("`{label}` expects a string argument, got `{}`", expr.ty.rust_type()),
            ))
        }
    }

    pub(super) fn lower_str_list_arg(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let want = Type::list(Type::string());
        let expr = self.lower_expr(node, env, Some(&want))?;
        let coerced = self.coerce_expr(&node.location(), expr, &want).map_err(|_| {
            self.bad(
                &node.location(),
                format!("`{label}` expects `Vec<String>` argument"),
            )
        })?;
        Ok(format!("&*({})", strip_single_outer_parens(&coerced.code)))
    }

    pub(super) fn lower_i64_arg(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let expr = self.lower_expr(node, env, Some(&Type::i64()))?;
        if !expr.ty.is_int() {
            return Err(self.bad(
                &node.location(),
                format!("`{label}` expects an integer argument, got `{}`", expr.ty.rust_type()),
            ));
        }
        let coerced = self.coerce_expr(&node.location(), expr, &Type::i64())?;
        Ok(strip_single_outer_parens(&coerced.code).to_string())
    }

    pub(super) fn lower_int_as_i64_arg(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        label: &str,
    ) -> Result<String, CompileError> {
        let expr = self.lower_expr(node, env, Some(&Type::i64()))?;
        match expr.ty {
            Type::IntLit => Ok(format!("({} as i64)", expr.code)),
            Type::Scalar(ScalarType::I32) => Ok(format!("({} as i64)", expr.wrap())),
            Type::Scalar(ScalarType::I64) => Ok(strip_single_outer_parens(&expr.code).to_string()),
            _ => Err(self.bad(
                &node.location(),
                format!("`{label}` expects an integer argument, got `{}`", expr.ty.rust_type()),
            )),
        }
    }

    pub(super) fn finish_stdlib_fallible(
        &mut self,
        is_bang: bool,
        code: String,
        ok_ty: Type,
    ) -> LoweredExpr {
        if is_bang {
            self.fallible = true;
            self.escape_count += 1;
            self.mark_effect(EffectMask::FALLIBLE);
            LoweredExpr::new(format!("{code}?"), ok_ty, true)
        } else {
            LoweredExpr::new(code, Type::result(ok_ty, Type::string()), true)
        }
    }

    pub(super) fn lower_stdlib_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        const_name: &str,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        match const_name {
            "Fs" => self.lower_fs_call(call, name, env),
            "File" => self.lower_file_call(call, name, env),
            "Path" => self.lower_path_call(call, name, env),
            "Env" => self.lower_env_call(call, name, env),
            "Crypto" => self.lower_crypto_call(call, name, env),
            "Time" => self.lower_time_call(call, name, env),
            "Base64" => self.lower_base64_call(call, name, env),
            "Stdin" => self.lower_stdin_call(call, name, env),
            "Io" => self.lower_io_call(call, name, env),
            "Par" => self.lower_par_call(call, name, env),
            _ => unreachable!(),
        }
    }

    fn lower_fs_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Fs.{name}");
        let (base, is_bang) = match name.strip_suffix('!') {
            Some(b) => (b, true),
            None => (name, false),
        };
        match (base, is_bang) {
            ("read", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::read_to_string({p}).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::string()))
            }
            ("write", _) => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                let c = self.lower_str_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::write({p}, {c}).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::Unit))
            }
            ("write_bytes", _) => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                let b = self.lower_bytes_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::write({p}, {b}).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::Unit))
            }
            ("mkdir_p", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::create_dir_all({p}).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::Unit))
            }
            ("remove_dir_all", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::remove_dir_all({p}).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::Unit))
            }
            ("read_dir", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                self.require_runtime("fs_helpers");
                Ok(self.finish_stdlib_fallible(is_bang, format!("r2r_fs_read_dir({p})"), Type::list(Type::string())))
            }
            ("walk_files", _) => {
                let args = self.stdlib_pos_args(call, &label, 4)?;
                let root = self.lower_str_arg(&args[0], env, &label)?;
                let max_files = self.lower_i64_arg(&args[1], env, &label)?;
                let max_bytes = self.lower_i64_arg(&args[2], env, &label)?;
                let skip = self.lower_str_list_arg(&args[3], env, &label)?;
                self.mark_effect(EffectMask::IO);
                self.require_runtime("fs_walk");
                let code = format!("r2r_fs_walk_files({root}, {max_files}, {max_bytes}, {skip})");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::list(Type::string())))
            }
            ("exists?", false) | ("is_dir?", false) | ("is_file?", false) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let m = match base { "exists?" => "exists", "is_dir?" => "is_dir", _ => "is_file" };
                Ok(LoweredExpr::new(format!("std::path::Path::new({p}).{m}()"), Type::bool(), true))
            }
            ("canonicalize", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::canonicalize({p}).map(|__p| __p.to_string_lossy().into_owned()).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::string()))
            }
            ("file_size", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                self.require_runtime("fs_helpers");
                Ok(self.finish_stdlib_fallible(is_bang, format!("r2r_fs_file_size({p})"), Type::i64()))
            }
            ("is_symlink?", false) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                Ok(LoweredExpr::new(format!("std::fs::symlink_metadata({p}).map(|__m| __m.file_type().is_symlink()).unwrap_or(false)"), Type::bool(), true))
            }
            ("remove_file", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::remove_file({p}).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::Unit))
            }
            ("rename", _) => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let from = self.lower_str_arg(&args[0], env, &label)?;
                let to = self.lower_str_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::IO);
                let code = format!("std::fs::rename({from}, {to}).map_err(|__e| __e.to_string())");
                Ok(self.finish_stdlib_fallible(is_bang, code, Type::Unit))
            }
            ("mtime_ms", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                self.require_runtime("fs_cli_helpers");
                Ok(self.finish_stdlib_fallible(is_bang, format!("r2r_fs_mtime_ms({p})"), Type::i64()))
            }
            ("copy" | "read_link" | "stat" | "lstat", _) => self.lower_fs_meta_op(call, base, is_bang, &label, env),
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Fs`"),
                name,
                FS_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_path_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Path.{name}");
        match name {
            "join" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let a = self.lower_str_arg(&args[0], env, &label)?;
                let b = self.lower_str_arg(&args[1], env, &label)?;
                Ok(LoweredExpr::new(
                    format!("std::path::Path::new({a}).join({b}).to_string_lossy().into_owned()"),
                    Type::string(),
                    true,
                ))
            }
            "parent" | "file_name" | "file_stem" | "extension" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                Ok(LoweredExpr::new(
                    format!("std::path::Path::new({p}).{name}().map(|__p| __p.to_string_lossy().into_owned())"),
                    Type::opt(Type::string()),
                    true,
                ))
            }
            "strip_prefix" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                let root = self.lower_str_arg(&args[1], env, &label)?;
                Ok(LoweredExpr::new(
                    format!("std::path::Path::new({p}).strip_prefix({root}).ok().map(|__p| __p.to_string_lossy().into_owned())"),
                    Type::opt(Type::string()),
                    true,
                ))
            }
            "starts_with?" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let p = self.lower_str_arg(&args[0], env, &label)?;
                let pref = self.lower_str_arg(&args[1], env, &label)?;
                Ok(LoweredExpr::new(
                    format!("std::path::Path::new({p}).starts_with({pref})"),
                    Type::bool(),
                    true,
                ))
            }
            "contained_join" | "contained_join!" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let root = self.lower_str_arg(&args[0], env, &label)?;
                let rel = self.lower_str_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::IO);
                self.require_runtime("path_contained");
                let is_bang = name.ends_with('!');
                Ok(self.finish_stdlib_fallible(is_bang, format!("r2r_path_contained_join({root}, {rel})"), Type::string()))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Path`"),
                name,
                PATH_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_env_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Env.{name}");
        match name {
            "get" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let k = self.lower_str_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::IO);
                Ok(LoweredExpr::new(format!("std::env::var({k}).ok()"), Type::opt(Type::string()), true))
            }
            "get_or" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let k = self.lower_str_arg(&args[0], env, &label)?;
                let def = self.lower_str_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::IO);
                Ok(LoweredExpr::new(
                    format!("std::env::var({k}).unwrap_or_else(|_| {def}.to_string())"),
                    Type::string(),
                    true,
                ))
            }
            "temp_dir" => {
                let _ = self.stdlib_pos_args(call, &label, 0)?;
                self.mark_effect(EffectMask::IO);
                Ok(LoweredExpr::new(
                    "std::env::temp_dir().to_string_lossy().into_owned()".to_string(),
                    Type::string(),
                    true,
                ))
            }
            "current_dir" | "current_dir!" => {
                let _ = self.stdlib_pos_args(call, &label, 0)?;
                self.mark_effect(EffectMask::IO);
                let code = "std::env::current_dir().map(|__p| __p.to_string_lossy().into_owned()).map_err(|__e| __e.to_string())".to_string();
                Ok(self.finish_stdlib_fallible(name.ends_with('!'), code, Type::string()))
            }
            "pid" => {
                let _ = self.stdlib_pos_args(call, &label, 0)?;
                self.mark_effect(EffectMask::IO);
                Ok(LoweredExpr::new("i64::from(std::process::id())".to_string(), Type::i64(), true))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Env`"),
                name,
                ENV_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_crypto_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Crypto.{name}");
        let (base, is_bang) = match name.strip_suffix('!') {
            Some(b) => (b, true),
            None => (name, false),
        };
        match (base, is_bang) {
            ("sha256_hex", false) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let expr = self.lower_expr(&args[0], env, None)?;
                self.mark_effect(EffectMask::CRYPTO);
                self.require_runtime("crypto_sha256");
                if expr.ty.is_secret() {
                    self.mark_effect(EffectMask::SECRET);
                    Ok(LoweredExpr::new(format!("r2r_crypto_sha256_bytes({}.as_bytes())", expr.wrap()), Type::string(), true))
                } else if expr.ty == Type::string() || matches!(expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
                    Ok(LoweredExpr::new(format!("r2r_crypto_sha256_hex({})", expr.as_str_ref()), Type::string(), true))
                } else {
                    Err(self.bad(&args[0].location(), format!("`{label}` expects a string or secret argument, got `{}`", expr.ty.rust_type())))
                }
            }
            ("ct_eq", false) => self.lower_crypto_ct_eq(call, env),
            ("hex_encode", false) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let s = self.lower_str_arg(&args[0], env, &label)?;
                self.require_runtime("crypto_hex");
                Ok(LoweredExpr::new(format!("r2r_crypto_hex_encode({s})"), Type::string(), true))
            }
            ("random_hex", _) => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let n = self.lower_int_as_i64_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::CRYPTO);
                self.require_runtime("crypto_aead");
                Ok(self.finish_stdlib_fallible(is_bang, format!("r2r_crypto_random_hex({n})"), Type::string()))
            }
            ("aes256_gcm_encrypt", _) | ("aes256_gcm_decrypt", _) => {
                let args = self.stdlib_pos_args(call, &label, 4)?;
                let k = self.lower_str_arg(&args[0], env, &label)?;
                let payload = self.lower_str_arg(&args[1], env, &label)?;
                let salt = self.lower_str_arg(&args[2], env, &label)?;
                let info = self.lower_str_arg(&args[3], env, &label)?;
                self.mark_effect(EffectMask::CRYPTO);
                self.require_runtime("crypto_aead");
                let helper = if base == "aes256_gcm_encrypt" { "r2r_crypto_aes256_gcm_encrypt" } else { "r2r_crypto_aes256_gcm_decrypt" };
                Ok(self.finish_stdlib_fallible(is_bang, format!("{helper}({k}, {payload}, {salt}, {info})"), Type::string()))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Crypto`"),
                name,
                CRYPTO_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_time_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Time.{name}");
        match name {
            "now_ms" => {
                let _ = self.stdlib_pos_args(call, &label, 0)?;
                self.mark_effect(EffectMask::CLOCK);
                self.require_runtime("time_helpers");
                Ok(LoweredExpr::new("r2r_time_now_ms()".to_string(), Type::i64(), true))
            }
            "elapsed_ms" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let start = self.lower_i64_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::CLOCK);
                self.require_runtime("time_helpers");
                Ok(LoweredExpr::new(format!("r2r_time_elapsed_ms({start})"), Type::i64(), true))
            }
            "sleep_ms" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let ms = self.lower_int_as_i64_arg(&args[0], env, &label)?;
                self.mark_effect(EffectMask::CLOCK);
                self.require_runtime("time_helpers");
                Ok(LoweredExpr::new(format!("r2r_time_sleep_ms({ms})"), Type::Unit, true))
            }
            "sleep" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let dur_ty = Type::Opaque(crate::duration::DURATION_TYPE.to_string());
                let expr = self.lower_expr(&args[0], env, Some(&dur_ty))?;
                if expr.ty != dur_ty {
                    return Err(self.bad(
                        &args[0].location(),
                        format!(
                            "`Time.sleep` expects a `Duration` argument (e.g. `5.seconds` or `250.milliseconds`; use `Time.sleep_ms` for integer milliseconds), got `{}`",
                            expr.ty.rust_type()
                        ),
                    ));
                }
                self.mark_effect(EffectMask::CLOCK);
                Ok(LoweredExpr::new(
                    format!("std::thread::sleep({})", strip_single_outer_parens(&expr.code)),
                    Type::Unit,
                    true,
                ))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Time`"),
                name,
                TIME_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_base64_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Base64.{name}");
        match name {
            "encode" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let s = self.lower_str_arg(&args[0], env, &label)?;
                self.require_runtime("base64_helpers");
                Ok(LoweredExpr::new(format!("r2r_base64_encode({s})"), Type::string(), true))
            }
            "decode" | "decode!" => {
                let args = self.stdlib_pos_args(call, &label, 1)?;
                let s = self.lower_str_arg(&args[0], env, &label)?;
                self.require_runtime("base64_helpers");
                Ok(self.finish_stdlib_fallible(name.ends_with('!'), format!("r2r_base64_decode({s})"), crate::body::stdlib_bytes::r2r_bytes_ty()))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Base64`"),
                name,
                BASE64_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_stdin_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        if name == "each_line!" {
            return self.lower_stdin_each_line(call, env);
        }
        let label = format!("Stdin.{name}");
        let (base, is_bang) = match name.strip_suffix('!') {
            Some(b) => (b, true),
            None => (name, false),
        };
        match base {
            "read_all" => {
                let _ = self.stdlib_pos_args(call, &label, 0)?;
                self.mark_effect(EffectMask::IO);
                self.require_runtime("stdin_helpers");
                Ok(self.finish_stdlib_fallible(is_bang, "r2r_stdin_read_all()".to_string(), Type::string()))
            }
            "read_line" => {
                let _ = self.stdlib_pos_args(call, &label, 0)?;
                self.mark_effect(EffectMask::IO);
                self.require_runtime("stdin_line");
                Ok(self.finish_stdlib_fallible(is_bang, "r2r_stdin_read_line()".to_string(), Type::opt(Type::string())))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Stdin`"),
                name,
                STDIN_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_io_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        if name == "buffered" {
            return self.lower_io_buffered(call, env);
        }
        let label = format!("Io.{name}");
        if name == "tty?" {
            let _ = self.stdlib_pos_args(call, &label, 0)?;
            self.mark_effect(EffectMask::IO);
            return Ok(LoweredExpr::new("std::io::IsTerminal::is_terminal(&std::io::stdin())".to_string(), Type::bool(), true));
        }
        if name == "flush" {
            let _ = self.stdlib_pos_args(call, &label, 0)?;
            self.mark_effect(EffectMask::IO);
            self.require_runtime("io_helpers");
            return Ok(LoweredExpr::new("r2r_io_flush()".to_string(), Type::Unit, true));
        }
        let helper = match name {
            "print" => "r2r_io_print",
            "puts" => "r2r_io_puts",
            "eprintln" => "r2r_io_eprintln",
            _ => {
                return Err(self.bad_suggest(
                    &call.location(),
                    format!("unknown method `{name}` on `Io`"),
                    name,
                    IO_METHODS.iter().copied(),
                ));
            }
        };
        let args = self.stdlib_pos_args(call, &label, 1)?;
        if name == "puts" {
            if let Some(fused) = self.try_lower_io_puts_fusion(&args[0], env)? {
                return Ok(fused);
            }
        }
        let expr = self.lower_expr(&args[0], env, Some(&Type::string()))?;
        self.check_secret_log_arg(&args[0].location(), &expr.ty, &label)?;
        let s = if expr.ty == Type::string() || matches!(expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            expr.as_str_ref()
        } else {
            return Err(self.bad(&args[0].location(), format!("`{label}` expects a string argument, got `{}`", expr.ty.rust_type())));
        };
        self.mark_effect(EffectMask::IO);
        self.require_runtime("io_helpers");
        Ok(LoweredExpr::new(format!("{helper}({s})"), Type::Unit, true))
    }

}
