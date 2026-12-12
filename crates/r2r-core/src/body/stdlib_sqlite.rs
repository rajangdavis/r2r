use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::Type;
use r2r_zero::EffectMask;
use std::collections::BTreeMap;

const SQLITE_METHODS: &[&str] = &[
    "query_rows", "query_rows!", "query_scalar", "query_scalar!",
    "exec", "exec!", "exec_batch", "exec_batch!",
];

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_sqlite_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("Sqlite.{name}");
        let (base, is_bang) = match name.strip_suffix('!') {
            Some(b) => (b, true),
            None => (name, false),
        };
        match base {
            "query_rows" => {
                let args = self.stdlib_pos_args(call, &label, 3)?;
                let db = self.lower_str_arg(&args[0], env, &label)?;
                let sql = self.lower_str_arg(&args[1], env, &label)?;
                let params = self.lower_str_list_arg(&args[2], env, &label)?;
                self.mark_effect(EffectMask::DB_READ);
                self.uses_sqlite_runtime = true;
                self.require_runtime("sqlite_runtime");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_sqlite_query_rows({db}, {sql}, {params})"),
                    Type::list(Type::list(Type::string())),
                ))
            }
            "query_scalar" => {
                let args = self.stdlib_pos_args(call, &label, 3)?;
                let db = self.lower_str_arg(&args[0], env, &label)?;
                let sql = self.lower_str_arg(&args[1], env, &label)?;
                let params = self.lower_str_list_arg(&args[2], env, &label)?;
                self.mark_effect(EffectMask::DB_READ);
                self.uses_sqlite_runtime = true;
                self.require_runtime("sqlite_runtime");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_sqlite_query_scalar({db}, {sql}, {params})"),
                    Type::opt(Type::string()),
                ))
            }
            "exec" => {
                let args = self.stdlib_pos_args(call, &label, 3)?;
                let db = self.lower_str_arg(&args[0], env, &label)?;
                let sql = self.lower_str_arg(&args[1], env, &label)?;
                let params = self.lower_str_list_arg(&args[2], env, &label)?;
                self.mark_effect(EffectMask::DB_WRITE);
                self.uses_sqlite_runtime = true;
                self.require_runtime("sqlite_runtime");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_sqlite_exec({db}, {sql}, {params})"),
                    Type::i64(),
                ))
            }
            "exec_batch" => {
                let args = self.stdlib_pos_args(call, &label, 2)?;
                let db = self.lower_str_arg(&args[0], env, &label)?;
                let sql = self.lower_str_arg(&args[1], env, &label)?;
                self.mark_effect(EffectMask::DB_WRITE);
                self.uses_sqlite_runtime = true;
                self.require_runtime("sqlite_runtime");
                Ok(self.finish_stdlib_fallible(
                    is_bang,
                    format!("r2r_sqlite_exec_batch({db}, {sql})"),
                    Type::Unit,
                ))
            }
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Sqlite`"),
                name,
                SQLITE_METHODS.iter().copied(),
            )),
        }
    }
}
