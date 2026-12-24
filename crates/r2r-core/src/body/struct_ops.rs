use crate::body::control::strip_single_outer_parens;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{rust_local_ident, ScalarType, Type};
use std::collections::BTreeMap;

fn local_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    node.as_local_variable_read_node()
        .map(|lv| String::from_utf8_lossy(lv.name().as_slice()).into_owned())
}

fn plain_args<'a>(call: &ruby_prism::CallNode<'a>) -> Vec<ruby_prism::Node<'a>> {
    call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default()
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn own_value(&self, expr: &LoweredExpr) -> String {
        if expr.ty.is_copy_value() {
            return expr.code.clone();
        }
        if matches!(expr.code.as_str(), "None" | "true" | "false") {
            return expr.code.clone();
        }
        let place = expr.code.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        if place { format!("{}.clone()", expr.code) } else { expr.code.clone() }
    }

    pub(super) fn struct_field_read_code(&self, recv: &LoweredExpr, field: &str, fty: &Type) -> String {
        let base = format!("{}.{}", recv.wrap(), field);
        let is_place = recv.code == "self" || self.declared_locals.contains(recv.code.as_str());
        if fty.is_copy_value() || !is_place { base } else { format!("({base}).clone()") }
    }

    fn place_expr(
        &self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Option<(String, Type)> {
        if let Some(name) = local_name(node) {
            if let Some(ty) = env.get(&name) {
                return Some((rust_local_ident(&name), ty.clone()));
            }
            if let Some(Type::Struct(sname)) = env.get("self") {
                let fields = self.config.structs.get(sname)?;
                let (_, fty) = fields.iter().find(|(f, _)| f == &name)?;
                return Some((format!("self.{name}"), fty.clone()));
            }
            return None;
        }
        let call = node.as_call_node()?;
        if call.arguments().is_some() || call.block().is_some() {
            return None;
        }
        let recv = call.receiver()?;
        let field = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if recv.as_self_node().is_some() {
            let Type::Struct(sname) = env.get("self")?.clone() else { return None };
            let (_, fty) = self.config.structs.get(&sname)?.iter().find(|(f, _)| f == &field)?;
            return Some((format!("self.{field}"), fty.clone()));
        }
        let base = local_name(&recv)?;
        let Type::Struct(sname) = env.get(&base)?.clone() else { return None };
        let (_, fty) = self.config.structs.get(&sname)?.iter().find(|(f, _)| f == &field)?;
        Some((format!("{}.{}", rust_local_ident(&base), field), fty.clone()))
    }

    pub(super) fn try_lower_list_push_stmt(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if name != "push" && name != "<<" {
            return Ok(None);
        }
        if call.block().is_some() {
            return Ok(None);
        }
        let Some(recv_node) = call.receiver() else { return Ok(None) };
        let Some((target, ty)) = self.place_expr(&recv_node, env) else { return Ok(None) };
        let Type::List(elem) = ty else { return Ok(None) };
        let args = plain_args(call);
        if args.len() != 1 {
            return Err(self.bad(&call.location(), format!("`{name}` expects 1 argument, got {}", args.len())));
        }
        if self.config.params.iter().any(|(p, _)| *p == target) {
            return Err(self.bad(&call.location(), format!("cannot mutate parameter `{target}`; declare a mutable local list")));
        }
        self.note_place_mutation(&target);
        let item = self.lower_expr(&args[0], env, Some(&elem))?;
        let coerced = self.coerce_expr(&args[0].location(), item, &elem)?;
        Ok(Some(format!("{target}.push({});", self.own_value(&coerced))))
    }

    pub(super) fn try_lower_struct_field_write(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if matches!(name.as_str(), "==" | "!=" | ">=" | "<=") {
            return Ok(None);
        }
        let Some(field) = name.strip_suffix('=') else { return Ok(None) };
        if field.is_empty() || call.block().is_some() {
            return Ok(None);
        }
        let Some(recv_node) = call.receiver() else { return Ok(None) };
        let (base_code, sname) = if recv_node.as_self_node().is_some() {
            let Some(Type::Struct(sname)) = env.get("self").cloned() else { return Ok(None) };
            ("self".to_string(), sname)
        } else {
            let Some(var) = local_name(&recv_node) else { return Ok(None) };
            let Some(Type::Struct(sname)) = env.get(&var).cloned() else { return Ok(None) };
            (rust_local_ident(&var), sname)
        };
        let fields = self.config.structs.get(&sname).cloned().unwrap_or_default();
        let Some((_, fty)) = fields.iter().find(|(f, _)| f == field).cloned() else {
            return Err(self.bad_suggest(&call.location(), format!("unknown field `{field}` on struct `{sname}`"), field, fields.iter().map(|(f, _)| f.as_str())));
        };
        let args = plain_args(call);
        if args.len() != 1 {
            return Err(self.bad(&call.location(), format!("field write `{field}=` expects 1 value, got {}", args.len())));
        }
        let val = self.lower_expr(&args[0], env, Some(&fty))?;
        let coerced = self.coerce_expr(&args[0].location(), val, &fty)?;
        self.note_place_mutation(&format!("{base_code}.{field}"));
        Ok(Some(format!("{base_code}.{field} = {};", coerced.code)))
    }

    pub(super) fn try_lower_struct_op_write(
        &mut self,
        node: &ruby_prism::CallOperatorWriteNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        let Some(recv_node) = node.receiver() else { return Ok(None) };
        let (base_code, sname) = if recv_node.as_self_node().is_some() {
            let Some(Type::Struct(sname)) = env.get("self").cloned() else { return Ok(None) };
            ("self".to_string(), sname)
        } else {
            let Some(var) = local_name(&recv_node) else { return Ok(None) };
            let Some(Type::Struct(sname)) = env.get(&var).cloned() else { return Ok(None) };
            (rust_local_ident(&var), sname)
        };
        let field = String::from_utf8_lossy(node.read_name().as_slice()).into_owned();
        let op = String::from_utf8_lossy(node.binary_operator().as_slice()).into_owned();
        let fields = self.config.structs.get(&sname).cloned().unwrap_or_default();
        let Some((_, fty)) = fields.iter().find(|(f, _)| f == &field).cloned() else {
            return Err(self.bad_suggest(&node.location(), format!("unknown field `{field}` on struct `{sname}`"), &field, fields.iter().map(|(f, _)| f.as_str())));
        };
        let val = self.lower_expr(&node.value(), env, Some(&fty))?;
        let coerced = self.coerce_expr(&node.value().location(), val, &fty)?;
        let place = format!("{base_code}.{field}");
        self.note_place_mutation(&place);
        if fty == Type::string() && op == "+" {
            return Ok(Some(format!("{place}.push_str({});", coerced.as_str_ref())));
        }
        if op != "+" {
            return Err(self.bad(&node.location(), format!("operator `{op}=` is not supported on struct field `{field}`")));
        }
        let suffix = match fty {
            Type::Scalar(ScalarType::I32) => "i32",
            Type::Scalar(ScalarType::I64) | Type::IntLit => "i64",
            _ => return Err(self.bad(&node.location(), format!("operator `+` is not supported on field `{field}` of type `{}`", fty.rust_type()))),
        };
        let kind = format!("add:{suffix}");
        self.record_checked_op(&kind);
        Ok(Some(format!("{place} = checked_add_{suffix}({place}, {})?;", strip_single_outer_parens(&coerced.code))))
    }

    pub(super) fn lower_struct_new(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        fields: &[(String, Type)],
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), format!("`{name}.new` does not accept a block")));
        }
        let (pos_nodes, kw_nodes) = crate::body::calls::split_call_args(self, call)?;
        if !pos_nodes.is_empty() {
            return Err(self.bad(loc, format!("`{name}.new` takes keyword arguments only")));
        }
        let field_names: Vec<&str> = fields.iter().map(|(f, _)| f.as_str()).collect();
        let mut given: BTreeMap<String, ruby_prism::Node<'a>> = BTreeMap::new();
        for (kname, kloc, kval) in kw_nodes {
            if !fields.iter().any(|(f, _)| f == &kname) {
                return Err(self.bad_suggest(&kloc, format!("unknown field `{kname}` on struct `{name}`"), &kname, field_names.iter().copied()));
            }
            if given.insert(kname.clone(), kval).is_some() {
                return Err(self.bad(&kloc, format!("duplicate field `{kname}` in `{name}.new`")));
            }
        }
        let mut parts = Vec::with_capacity(given.len());
        for (fname, fty) in fields {
            let Some(val_node) = given.get(fname) else { continue };
            let expr = self.lower_expr(val_node, env, Some(fty))?;
            let coerced = self.coerce_expr(&val_node.location(), expr, fty)?;
            parts.push(format!("{fname}: {}", self.own_value(&coerced)));
        }
        let code = if parts.is_empty() {
            format!("{name}::default()")
        } else if parts.len() == fields.len() {
            format!("{name} {{ {} }}", parts.join(", "))
        } else {
            format!("{name} {{ {}, ..{name}::default() }}", parts.join(", "))
        };
        Ok(LoweredExpr::new(code, Type::Struct(name.to_string()), true))
    }
}
