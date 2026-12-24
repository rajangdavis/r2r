use crate::ir::{FieldSpec, McpIr, ParamsSpec};
use r2r_core::type_defs::{EnumPayload, NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::{ScalarType, Type};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// JSON Schema draft URI stamped onto every generated MCP parameter schema.
pub const JSON_SCHEMA_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// Build a deterministic JSON Schema 2020-12 object for a single `ParamsSpec`.
pub fn params_json_schema(spec: &ParamsSpec, ir: &McpIr) -> Value {
    let mut root = Map::new();
    root.insert(
        "$schema".to_string(),
        Value::String(JSON_SCHEMA_2020_12.to_string()),
    );
    root.insert("title".to_string(), Value::String(spec.name.clone()));
    root.insert("type".to_string(), Value::String("object".to_string()));

    let mut properties = Map::new();
    let mut required = Vec::new();

    for field in &spec.fields {
        let prop = field_json_schema(field, ir);
        properties.insert(field.name.clone(), prop);
        if !field.optional && !field.ty.is_opt() {
            required.push(Value::String(field.name.clone()));
        }
    }

    root.insert("properties".to_string(), Value::Object(properties));
    if !required.is_empty() {
        root.insert("required".to_string(), Value::Array(required));
    }
    root.insert("additionalProperties".to_string(), Value::Bool(false));
    Value::Object(root)
}

/// Render a deterministic pretty-printed JSON Schema 2020-12 string for `spec`.
pub fn params_json_schema_string(spec: &ParamsSpec, ir: &McpIr) -> String {
    serde_json::to_string_pretty(&params_json_schema(spec, ir))
        .unwrap_or_else(|_| "{}".to_string())
}

/// Build deterministic JSON Schema 2020-12 objects keyed by schema name for all `params` / `output`.
pub fn all_schemas(ir: &McpIr) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    for spec in &ir.params {
        map.insert(spec.name.clone(), params_json_schema(spec, ir));
    }
    map
}

fn field_json_schema(field: &FieldSpec, ir: &McpIr) -> Value {
    let inner_ty = field.ty.unwrap_opt().unwrap_or(&field.ty);
    let mut obj = match type_schema_map(inner_ty, ir) {
        Value::Object(m) => m,
        _ => Map::new(),
    };

    if let Some(ref desc) = field.description {
        obj.insert("description".to_string(), Value::String(desc.clone()));
    }
    if let Some(ref min_s) = field.constraints.min {
        if let Some(num) = parse_json_number(min_s) {
            obj.insert("minimum".to_string(), num);
        }
    }
    if let Some(ref max_s) = field.constraints.max {
        if let Some(num) = parse_json_number(max_s) {
            obj.insert("maximum".to_string(), num);
        }
    }
    if let Some(min_len) = field.constraints.min_length {
        obj.insert("minLength".to_string(), Value::from(min_len as u64));
    }
    if let Some(max_len) = field.constraints.max_length {
        obj.insert("maxLength".to_string(), Value::from(max_len as u64));
    }
    if let Some(ref pat) = field.constraints.pattern {
        obj.insert("pattern".to_string(), Value::String(pat.clone()));
    }
    if let Some(ref vals) = field.constraints.enum_values {
        let arr = vals.iter().map(|v| Value::String(v.clone())).collect();
        obj.insert("enum".to_string(), Value::Array(arr));
    }
    if let Some(min_items) = field.constraints.min_items {
        obj.insert("minItems".to_string(), Value::from(min_items as u64));
    }
    if let Some(max_items) = field.constraints.max_items {
        obj.insert("maxItems".to_string(), Value::from(max_items as u64));
    }
    if let Some(ref def) = field.default {
        obj.insert("default".to_string(), parse_default_value(def, inner_ty));
    }

    Value::Object(obj)
}

fn type_schema_map(ty: &Type, ir: &McpIr) -> Value {
    let mut obj = Map::new();
    match ty {
        Type::Scalar(ScalarType::I32) => {
            obj.insert("type".to_string(), Value::String("integer".to_string()));
            obj.insert("format".to_string(), Value::String("int32".to_string()));
        }
        Type::Scalar(ScalarType::I64) | Type::IntLit => {
            obj.insert("type".to_string(), Value::String("integer".to_string()));
            obj.insert("format".to_string(), Value::String("int64".to_string()));
        }
        Type::Scalar(ScalarType::F64) => {
            obj.insert("type".to_string(), Value::String("number".to_string()));
        }
        Type::Scalar(ScalarType::Bool) => {
            obj.insert("type".to_string(), Value::String("boolean".to_string()));
        }
        Type::Scalar(ScalarType::String) => {
            obj.insert("type".to_string(), Value::String("string".to_string()));
        }
        Type::List(inner) => {
            obj.insert("type".to_string(), Value::String("array".to_string()));
            obj.insert("items".to_string(), type_schema_map(inner, ir));
        }
        Type::Opt(inner) => {
            return type_schema_map(inner, ir);
        }
        Type::Map(val) => {
            obj.insert("type".to_string(), Value::String("object".to_string()));
            obj.insert("additionalProperties".to_string(), type_schema_map(val, ir));
        }
        Type::Set(inner) => {
            obj.insert("type".to_string(), Value::String("array".to_string()));
            obj.insert("items".to_string(), type_schema_map(inner, ir));
            obj.insert("uniqueItems".to_string(), Value::Bool(true));
        }
        Type::Enum { scalar, values, .. } => {
            let base = type_schema_map(&Type::Scalar(*scalar), ir);
            if let Value::Object(m) = base {
                obj = m;
            }
            let arr = values.iter().map(|v| Value::String(v.clone())).collect();
            obj.insert("enum".to_string(), Value::Array(arr));
        }
        Type::TaggedEnum(name) => {
            if let Some(spec) = ir.tagged_enums.iter().find(|e| e.name == *name) {
                return tagged_enum_schema(spec, ir);
            }
            obj.insert("type".to_string(), Value::String("object".to_string()));
        }
        Type::Newtype { name, inner } => {
            if let Some(spec) = ir.newtypes.iter().find(|n| n.name == *name) {
                return newtype_schema(spec, ir);
            }
            return type_schema_map(&Type::Scalar(*inner), ir);
        }
        Type::Struct(name) => {
            if let Some(p) = ir.find_params(name) {
                return params_json_schema(p, ir);
            }
            obj.insert("type".to_string(), Value::String("object".to_string()));
        }
        Type::Opaque(name) if name == "Json::Value" || name == "serde_json::Value" => {
            // Unrestricted JSON value: empty schema accepts any valid JSON.
        }
        Type::Opaque(_) | Type::Secret(_) | Type::Result(_, _) => {
            obj.insert("type".to_string(), Value::String("object".to_string()));
        }
        Type::Nil | Type::Unit => {
            obj.insert("type".to_string(), Value::String("null".to_string()));
        }
    }
    Value::Object(obj)
}

fn tagged_enum_schema(spec: &TaggedEnumSpec, ir: &McpIr) -> Value {
    let all_unit = spec
        .variants
        .iter()
        .all(|v| matches!(v.payload, EnumPayload::Unit));
    let mut obj = Map::new();
    if all_unit {
        obj.insert("type".to_string(), Value::String("string".to_string()));
        let vals = spec
            .variants
            .iter()
            .map(|v| Value::String(v.name.clone()))
            .collect();
        obj.insert("enum".to_string(), Value::Array(vals));
    } else {
        let mut variants = Vec::new();
        for v in &spec.variants {
            let mut vobj = Map::new();
            match &v.payload {
                EnumPayload::Unit => {
                    vobj.insert("const".to_string(), Value::String(v.name.clone()));
                }
                EnumPayload::Tuple(tys) => {
                    let mut props = Map::new();
                    let items: Vec<Value> = tys.iter().map(|t| type_schema_map(t, ir)).collect();
                    let mut arr = Map::new();
                    arr.insert("type".to_string(), Value::String("array".to_string()));
                    arr.insert("prefixItems".to_string(), Value::Array(items));
                    props.insert(v.name.clone(), Value::Object(arr));
                    vobj.insert("type".to_string(), Value::String("object".to_string()));
                    vobj.insert("properties".to_string(), Value::Object(props));
                    vobj.insert(
                        "required".to_string(),
                        Value::Array(vec![Value::String(v.name.clone())]),
                    );
                }
                EnumPayload::Struct(fields) => {
                    let mut inner_props = Map::new();
                    let mut inner_req = Vec::new();
                    for (fname, fty) in fields {
                        inner_props.insert(fname.clone(), type_schema_map(fty, ir));
                        if !fty.is_opt() {
                            inner_req.push(Value::String(fname.clone()));
                        }
                    }
                    let mut inner = Map::new();
                    inner.insert("type".to_string(), Value::String("object".to_string()));
                    inner.insert("properties".to_string(), Value::Object(inner_props));
                    if !inner_req.is_empty() {
                        inner.insert("required".to_string(), Value::Array(inner_req));
                    }
                    let mut props = Map::new();
                    props.insert(v.name.clone(), Value::Object(inner));
                    vobj.insert("type".to_string(), Value::String("object".to_string()));
                    vobj.insert("properties".to_string(), Value::Object(props));
                    vobj.insert(
                        "required".to_string(),
                        Value::Array(vec![Value::String(v.name.clone())]),
                    );
                }
            }
            variants.push(Value::Object(vobj));
        }
        obj.insert("oneOf".to_string(), Value::Array(variants));
    }
    Value::Object(obj)
}

fn newtype_schema(spec: &NewtypeSpec, ir: &McpIr) -> Value {
    let mut obj = match type_schema_map(&Type::Scalar(spec.inner), ir) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    if let Some(min) = spec.min_i64 {
        obj.insert("minimum".to_string(), Value::from(min));
    }
    if let Some(max) = spec.max_i64 {
        obj.insert("maximum".to_string(), Value::from(max));
    }
    if let Some(min) = spec.min_f64 {
        if let Some(n) = serde_json::Number::from_f64(min) {
            obj.insert("minimum".to_string(), Value::Number(n));
        }
    }
    if let Some(max) = spec.max_f64 {
        if let Some(n) = serde_json::Number::from_f64(max) {
            obj.insert("maximum".to_string(), Value::Number(n));
        }
    }
    let min_len = spec.min_length.or(if spec.non_empty { Some(1) } else { None });
    if let Some(ml) = min_len {
        obj.insert("minLength".to_string(), Value::from(ml as u64));
    }
    if let Some(ml) = spec.max_length {
        obj.insert("maxLength".to_string(), Value::from(ml as u64));
    }
    Value::Object(obj)
}

fn parse_json_number(raw: &str) -> Option<Value> {
    if let Ok(i) = raw.parse::<i64>() {
        return Some(Value::from(i));
    }
    raw.parse::<f64>()
        .ok()
        .and_then(serde_json::Number::from_f64)
        .map(Value::Number)
}

fn parse_default_value(raw: &str, ty: &Type) -> Value {
    match ty {
        Type::Scalar(ScalarType::Bool) => match raw {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::String(raw.to_string()),
        },
        Type::Scalar(ScalarType::I32 | ScalarType::I64) | Type::IntLit => raw
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(raw.to_string())),
        Type::Scalar(ScalarType::F64) => raw
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(raw.to_string())),
        _ => Value::String(raw.to_string()),
    }
}
