//! Lowering for declarative SQL calls inside MCP tool/resource/prompt bodies.
//!
//! Supports bare db.<query> / db.<execute> calls and structured json({ ... })
//! wrappers so tools always return deterministic JSON strings.

use crate::reader::body_ext::to_pascal_case;
use crate::reader::body_lower::{LExpr, McpBodyLowerer};
use crate::reader::decl::bad_suggest;
use r2r_core::body::rust_string_literal;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util;
use r2r_core::reflect::Effect;
use r2r_core::types::{ScalarType, Type};
use std::collections::BTreeMap;

/// Marker type for a query result that still needs JSON serialization.
pub(crate) const SQL_QUERY_TY: &str = "__SqlQueryValue";
/// Marker type for an execute affected-row count.
pub(crate) const SQL_EXEC_TY: &str = "__SqlExecRows";

impl<'a> McpBodyLowerer<'a> {
    pub(super) fn lower_db_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        if !self.ctx.db_access {
            return Err(self.bad(
                &call.location(),
                "E-RMCP-DB",
                "database calls are only allowed in tool/resource/prompt bodies, not helpers",
            ));
        }
        if let Some(spec) = self.ctx.sql_queries.get(name).cloned() {
            let fields = self.lower_db_args(call, &spec.args, env)?;
            self.uses_async = true;
            self.fallible = true;
            self.effects.push(Effect::Async);
            self.effects.push(Effect::Fallible);
            let effect = if spec.effects.contains(&Effect::DbWrite) {
                Effect::DbWrite
            } else {
                Effect::DbRead
            };
            self.effects.push(effect);
            let code = db_call_code(name, &fields);
            return Ok(LExpr::new(code, Type::Opaque(SQL_QUERY_TY.to_string()), false));
        }
        if let Some(spec) = self.ctx.sql_executes.get(name).cloned() {
            let fields = self.lower_db_args(call, &spec.args, env)?;
            self.uses_async = true;
            self.fallible = true;
            self.effects.push(Effect::Async);
            self.effects.push(Effect::Fallible);
            self.effects.push(Effect::DbWrite);
            let code = db_call_code(name, &fields);
            return Ok(LExpr::new(code, Type::Opaque(SQL_EXEC_TY.to_string()), false));
        }
        let mut candidates: Vec<&str> = self.ctx.sql_queries.keys().map(String::as_str).collect();
        candidates.extend(self.ctx.sql_executes.keys().map(String::as_str));
        Err(bad_suggest(
            self.ctx.path,
            self.ctx.source,
            &call.location(),
            "E-RMCP-DB",
            format!("unknown database function db.{name}"),
            name,
            candidates.into_iter(),
        ))
    }

    fn lower_db_args(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        specs: &[r2r_sql::QueryArgSpec],
        env: &BTreeMap<String, Type>,
    ) -> Result<Vec<String>, CompileError> {
        if call.block().is_some() {
            return Err(self.bad(&call.location(), "E-RMCP-DB", "database calls do not accept blocks"));
        }
        let raw_args: Vec<_> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let mut positional = Vec::new();
        let mut kwargs: BTreeMap<String, ruby_prism::Node<'a>> = BTreeMap::new();
        for arg in raw_args {
            if let Some(kwh) = arg.as_keyword_hash_node() {
                for el in kwh.elements().iter() {
                    let Some(assoc) = el.as_assoc_node() else {
                        return Err(self.bad(&el.location(), "E-RMCP-DB", "splat arguments are not supported"));
                    };
                    let Some(key) = prism_util::as_symbol_or_string(&assoc.key()) else {
                        return Err(self.bad(&assoc.key().location(), "E-RMCP-DB", "keyword argument name must be a symbol"));
                    };
                    if kwargs.insert(key.clone(), assoc.value()).is_some() {
                        return Err(self.bad(&assoc.key().location(), "E-RMCP-DB", format!("duplicate keyword argument {key}")));
                    }
                }
            } else {
                positional.push(arg);
            }
        }
        let mut fields = Vec::with_capacity(specs.len());
        let mut next_pos = 0usize;
        for spec in specs {
            let node: &ruby_prism::Node<'a> = if let Some(node) = kwargs.get(&spec.name) {
                node
            } else if next_pos < positional.len() {
                let node = &positional[next_pos];
                next_pos += 1;
                node
            } else {
                return Err(self.bad(
                    &call.location(),
                    "E-RMCP-DB",
                    format!("missing argument {} for database call", spec.name),
                ));
            };
            let expected = scalar_type(spec.ty);
            let e = self.lower_expr(node, env, Some(&expected))?;
            self.reject_secret_expr(&node.location(), &e.ty, "db")?;
            fields.push(format!("{}: {}", spec.name, pass_scalar(&e, spec.ty)));
        }
        if let Some(extra) = positional.get(next_pos) {
            return Err(self.bad(&extra.location(), "E-RMCP-DB", "too many positional arguments for database call"));
        }
        if let Some((key, node)) = kwargs
            .iter()
            .find(|(k, _)| !specs.iter().any(|s| s.name == **k))
        {
            return Err(self.bad(&node.location(), "E-RMCP-DB", format!("unknown keyword argument {key}")));
        }
        Ok(fields)
    }

    pub(super) fn lower_json_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let Some(first) = raw_args.first() else {
            return Err(self.bad(&call.location(), "E-BODY", "json requires an argument"));
        };
        let value = self.lower_json_value(first, env)?;
        Ok(LExpr::new(
            format!("serde_json::to_string(&{value}).unwrap_or_default()"),
            Type::string(),
            true,
        ))
    }

    fn lower_json_value(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        if let Some(hash) = node.as_hash_node() {
            let mut pairs = Vec::new();
            for el in hash.elements().iter() {
                let Some(assoc) = el.as_assoc_node() else {
                    return Err(self.bad(&el.location(), "E-BODY", "splat is not supported inside json objects"));
                };
                let Some(key) = prism_util::as_symbol_or_string(&assoc.key()) else {
                    return Err(self.bad(&assoc.key().location(), "E-BODY", "json object keys must be strings or symbols"));
                };
                let value = self.lower_json_value(&assoc.value(), env)?;
                pairs.push(format!("{}: {value}", rust_string_literal(&key)));
            }
            return Ok(format!("serde_json::json!({{ {} }})", pairs.join(", ")));
        }
        if let Some(kwh) = node.as_keyword_hash_node() {
            let mut pairs = Vec::new();
            for el in kwh.elements().iter() {
                let Some(assoc) = el.as_assoc_node() else {
                    return Err(self.bad(&el.location(), "E-BODY", "splat is not supported inside json objects"));
                };
                let Some(key) = prism_util::as_symbol_or_string(&assoc.key()) else {
                    return Err(self.bad(&assoc.key().location(), "E-BODY", "json object keys must be strings or symbols"));
                };
                let value = self.lower_json_value(&assoc.value(), env)?;
                pairs.push(format!("{}: {value}", rust_string_literal(&key)));
            }
            return Ok(format!("serde_json::json!({{ {} }})", pairs.join(", ")));
        }
        if let Some(arr) = node.as_array_node() {
            let mut items = Vec::new();
            for el in arr.elements().iter() {
                items.push(self.lower_json_value(&el, env)?);
            }
            return Ok(format!("serde_json::json!([{}])", items.join(", ")));
        }
        let e = self.lower_expr(node, env, None)?;
        self.reject_secret_expr(&node.location(), &e.ty, "json")?;
        if is_sql_marker(&e.ty) {
            Ok(format!(
                "serde_json::to_value({}).unwrap_or(serde_json::Value::Null)",
                e.wrap()
            ))
        } else {
            Ok(e.code)
        }
    }
}

fn db_call_code(name: &str, fields: &[String]) -> String {
    if fields.is_empty() {
        format!("db::{name}(&self.db).await.map_err(|e| e.to_string())?")
    } else {
        let params = format!("{}Params", to_pascal_case(name));
        format!(
            "db::{name}(&self.db, &db::{params} {{ {} }}).await.map_err(|e| e.to_string())?",
            fields.join(", ")
        )
    }
}

fn is_sql_marker(ty: &Type) -> bool {
    matches!(ty, Type::Opaque(n) if n == SQL_QUERY_TY || n == SQL_EXEC_TY)
}

fn scalar_type(ty: ScalarType) -> Type {
    match ty {
        ScalarType::I32 => Type::i32(),
        ScalarType::I64 => Type::i64(),
        ScalarType::F64 => Type::f64(),
        ScalarType::Bool => Type::bool(),
        ScalarType::String => Type::string(),
    }
}

fn pass_scalar(expr: &LExpr, ty: ScalarType) -> String {
    match ty {
        ScalarType::String => expr.as_owned_string(),
        ScalarType::I32 => format!("({}) as i32", expr.wrap()),
        ScalarType::I64 => expr.code.clone(),
        ScalarType::F64 => format!("({}) as f64", expr.wrap()),
        ScalarType::Bool => expr.code.clone(),
    }
}

/// Serialize a bare SQL tail expression into its deterministic JSON string form.
pub(super) fn coerce_serialized_tail(tail: LExpr) -> LExpr {
    match &tail.ty {
        Type::Opaque(n) if n == SQL_QUERY_TY => LExpr::new(
            format!("serde_json::to_string(&{}).unwrap_or_default()", tail.wrap()),
            Type::string(),
            true,
        ),
        Type::Opaque(n) if n == SQL_EXEC_TY => {
            let mut code = String::from(
                "serde_json::to_string(&serde_json::json!({ \"ok\": true, \"rows_affected\": ",
            );
            code.push_str(&tail.wrap());
            code.push_str(" })).unwrap_or_default()");
            LExpr::new(code, Type::string(), true)
        }
        _ => tail,
    }
}
