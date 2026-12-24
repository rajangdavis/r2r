use crate::body::calls::split_call_args;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::Type;
use std::collections::BTreeMap;

const REGEXP_CONST_METHODS: &[&str] = &["new", "new!", "compile", "compile!", "escape"];
const REGEXP_VALUE_METHODS: &[&str] = &[
    "match?", "find", "find_span", "find_all", "captures", "sub", "gsub", "split", "source",
];
const REGEXP_NEW_KWS: &[&str] = &["ignore_case", "case_insensitive"];

pub(super) const RUNTIME_REGEX_RUNTIME: &str = r#"
#[allow(dead_code)]
type R2rRegex = regex::Regex;

#[allow(dead_code)]
fn r2r_regex_new(pat: &str, ignore_case: bool) -> Result<R2rRegex, String> {
    regex::RegexBuilder::new(pat)
        .case_insensitive(ignore_case)
        .build()
        .map_err(|e| e.to_string())
}

#[allow(dead_code)]
fn r2r_regex_find_span(re: &R2rRegex, s: &str) -> Option<Vec<i64>> {
    re.find(s).map(|m| vec![m.start() as i64, m.end() as i64])
}

#[allow(dead_code)]
fn r2r_regex_captures(re: &R2rRegex, s: &str) -> Option<Vec<String>> {
    re.captures(s).map(|caps| {
        caps.iter()
            .map(|m| m.map_or_else(String::new, |x| x.as_str().to_string()))
            .collect()
    })
}

#[allow(dead_code)]
fn r2r_regex_split(re: &R2rRegex, s: &str) -> Vec<String> {
    re.split(s).map(str::to_string).collect()
}
"#;

pub(super) fn r2r_regex_ty() -> Type {
    Type::Opaque("R2rRegex".to_string())
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_regexp_const_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let label = format!("Regexp.{name}");
        self.require_no_block(call, &label)?;
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        match name {
            "new" | "new!" | "compile" | "compile!" => {
                let is_bang = name.ends_with('!');
                if pos_nodes.len() != 1 {
                    return Err(self.bad(
                        &loc,
                        format!("`{label}` expects 1 pattern argument, got {}", pos_nodes.len()),
                    ));
                }
                let pat = self.lower_expr(&pos_nodes[0], env, Some(&Type::string()))?;
                self.expect_string(&pos_nodes[0].location(), &pat.ty, &label)?;
                let mut ignore_case: Option<String> = None;
                for (kname, kloc, knode) in kw_nodes {
                    if !matches!(kname.as_str(), "ignore_case" | "case_insensitive") {
                        return Err(self.bad_suggest(
                            &kloc,
                            format!("unknown keyword argument `{kname}` for `{label}`"),
                            &kname,
                            REGEXP_NEW_KWS.iter().copied(),
                        ));
                    }
                    if ignore_case.is_some() {
                        return Err(self.bad(
                            &kloc,
                            format!("duplicate case-sensitivity keyword argument `{kname}` in `{label}`"),
                        ));
                    }
                    let val = self.lower_expr(&knode, env, Some(&Type::bool()))?;
                    if val.ty != Type::bool() {
                        return Err(self.bad(
                            &knode.location(),
                            format!(
                                "`{label}` keyword `{kname}:` expects `bool`, got `{}`",
                                val.ty.rust_type()
                            ),
                        ));
                    }
                    ignore_case = Some(val.code);
                }
                let ic_code = ignore_case.unwrap_or_else(|| "false".to_string());
                self.require_runtime("runtime_regex");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_regex_new({}, {ic_code})", pat.as_str_ref()),
                    r2r_regex_ty(),
                ))
            }
            "escape" => {
                if !kw_nodes.is_empty() {
                    return Err(self.bad(&loc, "`Regexp.escape` does not accept keyword arguments"));
                }
                if pos_nodes.len() != 1 {
                    return Err(self.bad(
                        &loc,
                        format!("`Regexp.escape` expects 1 argument, got {}", pos_nodes.len()),
                    ));
                }
                let s = self.lower_expr(&pos_nodes[0], env, Some(&Type::string()))?;
                self.expect_string(&pos_nodes[0].location(), &s.ty, "Regexp.escape")?;
                self.require_runtime("runtime_regex");
                Ok(LoweredExpr::new(
                    format!("regex::escape({})", s.as_str_ref()),
                    Type::string(),
                    true,
                ))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `Regexp`"),
                name,
                REGEXP_CONST_METHODS.iter().copied(),
            )),
        }
    }

    pub(super) fn lower_regexp_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: LoweredExpr,
        args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        self.require_no_block(call, name)?;
        self.require_runtime("runtime_regex");
        let r = recv.wrap();
        match name {
            "match?" => {
                self.require_arity(&loc, name, args, 1)?;
                let s_ref = if let Some(s) = self.try_lower_fs_entry_str_ref(&args[0], env)? { s } else {
                    let s = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                    self.expect_string(&args[0].location(), &s.ty, name)?;
                    s.as_str_ref()
                };
                Ok(LoweredExpr::new(format!("{r}.is_match({s_ref})"), Type::bool(), true))
            }
            "find" => {
                self.require_arity(&loc, name, args, 1)?;
                let s = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &s.ty, name)?;
                Ok(LoweredExpr::new(
                    format!("{r}.find({}).map(|__m| __m.as_str().to_string())", s.as_str_ref()),
                    Type::opt(Type::string()),
                    true,
                ))
            }
            "find_span" => {
                self.require_arity(&loc, name, args, 1)?;
                let s = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &s.ty, name)?;
                Ok(LoweredExpr::new(
                    format!("r2r_regex_find_span(&{r}, {})", s.as_str_ref()),
                    Type::opt(Type::list(Type::i64())),
                    true,
                ))
            }
            "find_all" => {
                self.require_arity(&loc, name, args, 1)?;
                let s = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &s.ty, name)?;
                Ok(LoweredExpr::new(
                    format!(
                        "{r}.find_iter({}).map(|__m| __m.as_str().to_string()).collect::<Vec<String>>()",
                        s.as_str_ref()
                    ),
                    Type::list(Type::string()),
                    true,
                ))
            }
            "captures" => {
                self.require_arity(&loc, name, args, 1)?;
                let s = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &s.ty, name)?;
                Ok(LoweredExpr::new(
                    format!("r2r_regex_captures(&{r}, {})", s.as_str_ref()),
                    Type::opt(Type::list(Type::string())),
                    true,
                ))
            }
            "sub" => {
                self.require_arity(&loc, name, args, 2)?;
                let s = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &s.ty, name)?;
                let repl = self.lower_expr(&args[1], env, Some(&Type::string()))?;
                self.expect_string(&args[1].location(), &repl.ty, name)?;
                Ok(LoweredExpr::new(
                    format!("{r}.replace({}, {}).into_owned()", s.as_str_ref(), repl.as_str_ref()),
                    Type::string(),
                    true,
                ))
            }
            "gsub" => {
                self.require_arity(&loc, name, args, 2)?;
                let s = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &s.ty, name)?;
                let repl = self.lower_expr(&args[1], env, Some(&Type::string()))?;
                self.expect_string(&args[1].location(), &repl.ty, name)?;
                Ok(LoweredExpr::new(
                    format!("{r}.replace_all({}, {}).into_owned()", s.as_str_ref(), repl.as_str_ref()),
                    Type::string(),
                    true,
                ))
            }
            "split" => {
                self.require_arity(&loc, name, args, 1)?;
                let s = self.lower_expr(&args[0], env, Some(&Type::string()))?;
                self.expect_string(&args[0].location(), &s.ty, name)?;
                Ok(LoweredExpr::new(
                    format!("r2r_regex_split(&{r}, {})", s.as_str_ref()),
                    Type::list(Type::string()),
                    true,
                ))
            }
            "source" => {
                self.require_arity(&loc, name, args, 0)?;
                Ok(LoweredExpr::new(
                    format!("{r}.as_str().to_string()"),
                    Type::string(),
                    true,
                ))
            }
            _ => Err(self.bad_suggest(
                &loc,
                format!("unknown method `{name}` on `Regexp`"),
                name,
                REGEXP_VALUE_METHODS.iter().copied(),
            )),
        }
    }
}
