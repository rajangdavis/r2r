//! Rails 8.1 ActiveRecord validations IR types, Prism parser, and semantic validator.
use crate::ir::SqlIr;
use crate::model::{model_table, table_to_record_fields, ModelSpec};
use crate::model_ext::ModelMethodSpec;
use crate::model_reader::{diag_loc, is_snake_ident};
use crate::schema::{is_sql_ident, TableSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::RUST_KW;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

fn default_true() -> bool { true }

/// Lifecycle context restricting when a validation rule executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ValidationContext { #[default] Any, Create, Update }

/// Database uniqueness constraint check declared via `uniqueness:`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniquenessSpec {
    #[serde(default)] pub scope: Vec<String>,
    #[serde(default = "default_true")] pub case_sensitive: bool,
    #[serde(default)] pub message: Option<String>,
}

/// Comparison operator for `validates :col, comparison: { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonOp { GreaterThan, GreaterThanOrEqualTo, LessThan, LessThanOrEqualTo, EqualTo, OtherThan }

/// Right-hand operand of a `comparison:` rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ComparisonTarget { Column(String), Int(i64), Float(f64), Str(String) }

/// One comparison check attached to a `ValidationRule`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComparisonSpec { pub op: ComparisonOp, pub target: ComparisonTarget }

/// Custom model validation method declared via `validate :method_name, ...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomValidationSpec {
    pub method: String,
    #[serde(default)] pub on: ValidationContext,
    #[serde(default)] pub if_cond: Option<String>,
    #[serde(default)] pub unless_cond: Option<String>,
    pub line: usize,
}

/// Declarative column validation rule declared via `validates :col, ...`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ValidationRule {
    pub column: String,
    pub presence: bool,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub min_i64: Option<i64>,
    pub max_i64: Option<i64>,
    pub min_f64: Option<f64>,
    pub max_f64: Option<f64>,
    pub inclusion: Option<Vec<String>>,
    pub format: Option<String>,
    pub line: usize,
    #[serde(default)] pub exact_length: Option<usize>,
    #[serde(default)] pub gt_i64: Option<i64>,
    #[serde(default)] pub lt_i64: Option<i64>,
    #[serde(default)] pub eq_i64: Option<i64>,
    #[serde(default)] pub ne_i64: Option<i64>,
    #[serde(default)] pub gt_f64: Option<f64>,
    #[serde(default)] pub lt_f64: Option<f64>,
    #[serde(default)] pub eq_f64: Option<f64>,
    #[serde(default)] pub ne_f64: Option<f64>,
    #[serde(default)] pub numericality: bool,
    #[serde(default)] pub only_integer: bool,
    #[serde(default)] pub odd: bool,
    #[serde(default)] pub even: bool,
    #[serde(default)] pub exclusion: Option<Vec<String>>,
    #[serde(default)] pub confirmation: bool,
    #[serde(default)] pub acceptance: bool,
    #[serde(default)] pub uniqueness: Option<UniquenessSpec>,
    #[serde(default)] pub comparisons: Vec<ComparisonSpec>,
    #[serde(default)] pub allow_nil: bool,
    #[serde(default)] pub allow_blank: bool,
    #[serde(default)] pub message: Option<String>,
    #[serde(default)] pub on: ValidationContext,
    #[serde(default)] pub if_cond: Option<String>,
    #[serde(default)] pub unless_cond: Option<String>,
}

fn err_val(path: &str, src: &str, idx: &LineIndex, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
    diag_loc(path, src, idx, loc, "E-MODEL-VALIDATE", msg)
}

fn parse_nonneg_usize(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, label: &str) -> Result<usize, CompileError> {
    let v = prism_util::as_i64(node).ok_or_else(|| err_val(path, src, idx, &node.location(), format!("`{label}` must be a non-negative integer")))?;
    if v < 0 { return Err(err_val(path, src, idx, &node.location(), format!("`{label}` must be >= 0"))); }
    Ok(v as usize)
}

fn parse_num_bound(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, label: &str) -> Result<(Option<i64>, Option<f64>), CompileError> {
    if let Some(iv) = prism_util::as_i64(node) { return Ok((Some(iv), Some(iv as f64))); }
    if let Some(fv) = prism_util::as_f64(node) { return Ok((None, Some(fv))); }
    Err(err_val(path, src, idx, &node.location(), format!("`{label}` must be an integer or float")))
}

fn parse_str_sym_arr(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, label: &str) -> Result<Vec<String>, CompileError> {
    let arr = node.as_array_node().ok_or_else(|| err_val(path, src, idx, &node.location(), format!("`{label}:` must be an array of strings or symbols")))?;
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        let item = if let Some(s) = prism_util::as_symbol_or_string(&elem) { s }
            else if let Some(i) = prism_util::as_i64(&elem) { i.to_string() }
            else { return Err(err_val(path, src, idx, &elem.location(), format!("`{label}:` elements must be static strings, symbols, or integers"))); };
        out.push(item);
    }
    Ok(out)
}

fn set_opt_msg(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, rule: &mut ValidationRule) -> Result<(), CompileError> {
    let msg = prism_util::as_string(node).ok_or_else(|| err_val(path, src, idx, &node.location(), "`message:` must be a static string"))?;
    if rule.message.is_none() { rule.message = Some(msg); }
    Ok(())
}

fn parse_list_opt(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, label: &str, rule: &mut ValidationRule) -> Result<Vec<String>, CompileError> {
    if node.as_array_node().is_some() { return parse_str_sym_arr(path, src, node, idx, label); }
    let hash = node.as_hash_node().ok_or_else(|| err_val(path, src, idx, &node.location(), format!("`{label}:` must be an array or `{{ in: [...] }}`")))?;
    let mut list = None;
    for elem in hash.elements().iter() {
        let assoc = elem.as_assoc_node().ok_or_else(|| err_val(path, src, idx, &elem.location(), format!("splat not allowed in `{label}:`")))?;
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| err_val(path, src, idx, &assoc.key().location(), format!("`{label}:` keys must be symbols")))?;
        match k.as_str() {
            "in" | "within" => list = Some(parse_str_sym_arr(path, src, &assoc.value(), idx, label)?),
            "message" => set_opt_msg(path, src, &assoc.value(), idx, rule)?,
            _ => return Err(err_val(path, src, idx, &assoc.key().location(), format!("unknown `{label}:` option `{k}`"))),
        }
    }
    list.ok_or_else(|| err_val(path, src, idx, &node.location(), format!("`{label}:` hash requires `in:`")))
}

fn parse_length_hash(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, rule: &mut ValidationRule) -> Result<(), CompileError> {
    let hash = node.as_hash_node().ok_or_else(|| err_val(path, src, idx, &node.location(), "`length:` must be a hash like `{ min: 1, max: 255 }`"))?;
    for elem in hash.elements().iter() {
        let assoc = elem.as_assoc_node().ok_or_else(|| err_val(path, src, idx, &elem.location(), "splat not allowed in `length:`"))?;
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| err_val(path, src, idx, &assoc.key().location(), "`length:` keys must be symbols"))?;
        match k.as_str() {
            "min" | "minimum" => rule.min_length = Some(parse_nonneg_usize(path, src, &assoc.value(), idx, "length.min")?),
            "max" | "maximum" => rule.max_length = Some(parse_nonneg_usize(path, src, &assoc.value(), idx, "length.max")?),
            "is" => rule.exact_length = Some(parse_nonneg_usize(path, src, &assoc.value(), idx, "length.is")?),
            "in" | "within" => {
                let range = assoc.value().as_range_node().ok_or_else(|| err_val(path, src, idx, &assoc.value().location(), "`length.in` must be an integer range"))?;
                let left = range.left().ok_or_else(|| err_val(path, src, idx, &range.location(), "`length.in` requires a lower bound"))?;
                let right = range.right().ok_or_else(|| err_val(path, src, idx, &range.location(), "`length.in` requires an upper bound"))?;
                let lo = parse_nonneg_usize(path, src, &left, idx, "length.in.min")?;
                let hi_raw = parse_nonneg_usize(path, src, &right, idx, "length.in.max")?;
                let hi = if range.is_exclude_end() {
                    if hi_raw == 0 { return Err(err_val(path, src, idx, &range.location(), "`length.in` exclusive upper bound must be > 0")); }
                    hi_raw - 1
                } else { hi_raw };
                rule.min_length = Some(lo);
                rule.max_length = Some(hi);
            }
            "message" => set_opt_msg(path, src, &assoc.value(), idx, rule)?,
            _ => return Err(err_val(path, src, idx, &assoc.key().location(), format!("unknown `length:` option `{k}`"))),
        }
    }
    Ok(())
}

fn parse_numericality_opt(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, rule: &mut ValidationRule) -> Result<(), CompileError> {
    if let Some(b) = prism_util::as_bool(node) { if b { rule.numericality = true; } return Ok(()); }
    let hash = node.as_hash_node().ok_or_else(|| err_val(path, src, idx, &node.location(), "`numericality:` must be `true` or a hash"))?;
    rule.numericality = true;
    for elem in hash.elements().iter() {
        let assoc = elem.as_assoc_node().ok_or_else(|| err_val(path, src, idx, &elem.location(), "splat not allowed in `numericality:`"))?;
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| err_val(path, src, idx, &assoc.key().location(), "`numericality:` keys must be symbols"))?;
        let v = &assoc.value();
        match k.as_str() {
            "min" | "greater_than_or_equal_to" => { let (iv, fv) = parse_num_bound(path, src, v, idx, "numericality.min")?; rule.min_i64 = iv; rule.min_f64 = fv; }
            "max" | "less_than_or_equal_to" => { let (iv, fv) = parse_num_bound(path, src, v, idx, "numericality.max")?; rule.max_i64 = iv; rule.max_f64 = fv; }
            "greater_than" => { let (iv, fv) = parse_num_bound(path, src, v, idx, "numericality.greater_than")?; rule.gt_i64 = iv; rule.gt_f64 = fv; }
            "less_than" => { let (iv, fv) = parse_num_bound(path, src, v, idx, "numericality.less_than")?; rule.lt_i64 = iv; rule.lt_f64 = fv; }
            "equal_to" => { let (iv, fv) = parse_num_bound(path, src, v, idx, "numericality.equal_to")?; rule.eq_i64 = iv; rule.eq_f64 = fv; }
            "other_than" => { let (iv, fv) = parse_num_bound(path, src, v, idx, "numericality.other_than")?; rule.ne_i64 = iv; rule.ne_f64 = fv; }
            "only_integer" => rule.only_integer = prism_util::as_bool(v).ok_or_else(|| err_val(path, src, idx, &v.location(), "`only_integer:` must be true or false"))?,
            "odd" => rule.odd = prism_util::as_bool(v).ok_or_else(|| err_val(path, src, idx, &v.location(), "`odd:` must be true or false"))?,
            "even" => rule.even = prism_util::as_bool(v).ok_or_else(|| err_val(path, src, idx, &v.location(), "`even:` must be true or false"))?,
            "allow_nil" => rule.allow_nil = prism_util::as_bool(v).ok_or_else(|| err_val(path, src, idx, &v.location(), "`allow_nil:` must be true or false"))?,
            "message" => set_opt_msg(path, src, v, idx, rule)?,
            _ => return Err(err_val(path, src, idx, &assoc.key().location(), format!("unknown `numericality:` option `{k}`"))),
        }
    }
    Ok(())
}

fn parse_format_pattern(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex) -> Result<String, CompileError> {
    if let Some(s) = prism_util::as_string(node) { return Ok(s); }
    if let Some(re) = node.as_regular_expression_node() {
        let raw = std::str::from_utf8(re.unescaped()).map_err(|_| err_val(path, src, idx, &node.location(), "`format:` regex must be valid UTF-8"))?;
        let s = raw.strip_prefix("\\A").map(|r| format!("^{r}")).unwrap_or_else(|| raw.to_string());
        return Ok(s.strip_suffix("\\z").or_else(|| s.strip_suffix("\\Z")).map(|r| format!("{r}$")).unwrap_or(s));
    }
    Err(err_val(path, src, idx, &node.location(), "`format:` must be a static string or regex literal"))
}

fn parse_format_opt(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, rule: &mut ValidationRule) -> Result<(), CompileError> {
    if let Some(hash) = node.as_hash_node() {
        let mut pat = None;
        for elem in hash.elements().iter() {
            let assoc = elem.as_assoc_node().ok_or_else(|| err_val(path, src, idx, &elem.location(), "splat not allowed in `format:`"))?;
            let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| err_val(path, src, idx, &assoc.key().location(), "`format:` keys must be symbols"))?;
            match k.as_str() {
                "with" => pat = Some(parse_format_pattern(path, src, &assoc.value(), idx)?),
                "message" => set_opt_msg(path, src, &assoc.value(), idx, rule)?,
                _ => return Err(err_val(path, src, idx, &assoc.key().location(), format!("unknown `format:` option `{k}`"))),
            }
        }
        rule.format = Some(pat.ok_or_else(|| err_val(path, src, idx, &node.location(), "`format:` hash requires `with:`"))?);
        return Ok(());
    }
    rule.format = Some(parse_format_pattern(path, src, node, idx)?);
    Ok(())
}

fn parse_uniqueness_opt(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, rule: &mut ValidationRule) -> Result<(), CompileError> {
    if let Some(b) = prism_util::as_bool(node) {
        rule.uniqueness = b.then(|| UniquenessSpec { scope: Vec::new(), case_sensitive: true, message: None });
        return Ok(());
    }
    let hash = node.as_hash_node().ok_or_else(|| err_val(path, src, idx, &node.location(), "`uniqueness:` must be `true` or a hash"))?;
    let mut spec = UniquenessSpec { scope: Vec::new(), case_sensitive: true, message: None };
    for elem in hash.elements().iter() {
        let assoc = elem.as_assoc_node().ok_or_else(|| err_val(path, src, idx, &elem.location(), "splat not allowed in `uniqueness:`"))?;
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| err_val(path, src, idx, &assoc.key().location(), "`uniqueness:` keys must be symbols"))?;
        let v = &assoc.value();
        match k.as_str() {
            "scope" => {
                let scopes = if let Some(s) = prism_util::as_symbol_or_string(v) { vec![s] }
                    else if v.as_array_node().is_some() { parse_str_sym_arr(path, src, v, idx, "uniqueness.scope")? }
                    else { return Err(err_val(path, src, idx, &v.location(), "`uniqueness.scope` must be a column symbol or array")); };
                for sc in scopes {
                    if !is_sql_ident(&sc) || RUST_KW.contains(&sc.as_str()) {
                        return Err(err_val(path, src, idx, &v.location(), format!("invalid `uniqueness.scope` column `{sc}`")));
                    }
                    spec.scope.push(sc);
                }
            }
            "case_sensitive" => spec.case_sensitive = prism_util::as_bool(v).ok_or_else(|| err_val(path, src, idx, &v.location(), "`case_sensitive:` must be true or false"))?,
            "message" => spec.message = Some(prism_util::as_string(v).ok_or_else(|| err_val(path, src, idx, &v.location(), "`message:` must be a static string"))?),
            _ => return Err(err_val(path, src, idx, &assoc.key().location(), format!("unknown `uniqueness:` option `{k}`"))),
        }
    }
    rule.uniqueness = Some(spec);
    Ok(())
}

fn parse_comparison_opt(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, rule: &mut ValidationRule) -> Result<(), CompileError> {
    let hash = node.as_hash_node().ok_or_else(|| err_val(path, src, idx, &node.location(), "`comparison:` must be a hash"))?;
    for elem in hash.elements().iter() {
        let assoc = elem.as_assoc_node().ok_or_else(|| err_val(path, src, idx, &elem.location(), "splat not allowed in `comparison:`"))?;
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| err_val(path, src, idx, &assoc.key().location(), "`comparison:` keys must be symbols"))?;
        let v = &assoc.value();
        let op = match k.as_str() {
            "greater_than" => ComparisonOp::GreaterThan,
            "greater_than_or_equal_to" => ComparisonOp::GreaterThanOrEqualTo,
            "less_than" => ComparisonOp::LessThan,
            "less_than_or_equal_to" => ComparisonOp::LessThanOrEqualTo,
            "equal_to" => ComparisonOp::EqualTo,
            "other_than" => ComparisonOp::OtherThan,
            "message" => { set_opt_msg(path, src, v, idx, rule)?; continue; }
            _ => return Err(err_val(path, src, idx, &assoc.key().location(), format!("unknown `comparison:` option `{k}`"))),
        };
        let target = if let Some(sym) = v.as_symbol_node() {
            let col = String::from_utf8_lossy(sym.unescaped()).into_owned();
            if !is_sql_ident(&col) || RUST_KW.contains(&col.as_str()) {
                return Err(err_val(path, src, idx, &v.location(), format!("invalid comparison column `{col}`")));
            }
            ComparisonTarget::Column(col)
        } else if let Some(iv) = prism_util::as_i64(v) { ComparisonTarget::Int(iv) }
        else if let Some(fv) = prism_util::as_f64(v) { ComparisonTarget::Float(fv) }
        else if let Some(sv) = prism_util::as_string(v) { ComparisonTarget::Str(sv) }
        else { return Err(err_val(path, src, idx, &v.location(), "`comparison:` target must be a column symbol, integer, float, or string")); };
        rule.comparisons.push(ComparisonSpec { op, target });
    }
    Ok(())
}

fn parse_bool_or_msg_opt(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, label: &str, rule: &mut ValidationRule) -> Result<bool, CompileError> {
    if let Some(b) = prism_util::as_bool(node) { return Ok(b); }
    let hash = node.as_hash_node().ok_or_else(|| err_val(path, src, idx, &node.location(), format!("`{label}:` must be true, false, or `{{ message: \"...\" }}`")))?;
    for elem in hash.elements().iter() {
        let assoc = elem.as_assoc_node().ok_or_else(|| err_val(path, src, idx, &elem.location(), format!("splat not allowed in `{label}:`")))?;
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| err_val(path, src, idx, &assoc.key().location(), format!("`{label}:` keys must be symbols")))?;
        if k == "message" { set_opt_msg(path, src, &assoc.value(), idx, rule)?; }
        else { return Err(err_val(path, src, idx, &assoc.key().location(), format!("unknown `{label}:` option `{k}`"))); }
    }
    Ok(true)
}

fn parse_on_ctx(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex) -> Result<ValidationContext, CompileError> {
    let s = prism_util::as_symbol_or_string(node).ok_or_else(|| err_val(path, src, idx, &node.location(), "`on:` must be `:create` or `:update`"))?;
    match s.as_str() {
        "create" => Ok(ValidationContext::Create),
        "update" => Ok(ValidationContext::Update),
        _ => Err(err_val(path, src, idx, &node.location(), format!("invalid `on: :{s}` (expected `:create` or `:update`)"))),
    }
}

fn parse_cond_name(path: &str, src: &str, node: &ruby_prism::Node<'_>, idx: &LineIndex, label: &str) -> Result<String, CompileError> {
    let s = prism_util::as_symbol_or_string(node).ok_or_else(|| err_val(path, src, idx, &node.location(), format!("`{label}:` must be a predicate symbol")))?;
    let base = s.strip_suffix('?').unwrap_or(&s);
    if !is_snake_ident(base) || RUST_KW.contains(&base) {
        return Err(err_val(path, src, idx, &node.location(), format!("invalid `{label}:` predicate `{s}`")));
    }
    Ok(s)
}

/// Parse one `validates :col, ...` or multi-column `validates :a, :b, ...` declaration.
pub(crate) fn parse_validates_call(path: &str, src: &str, child: &DslCall<'_>, idx: &LineIndex) -> Result<Vec<ValidationRule>, CompileError> {
    if child.pos.is_empty() { return Err(err_val(path, src, idx, &child.loc, "`validates` requires a column name symbol")); }
    let mut columns = Vec::with_capacity(child.pos.len());
    for node in &child.pos {
        let col = prism_util::as_symbol_or_string(node).ok_or_else(|| err_val(path, src, idx, &node.location(), "`validates` requires a column name symbol"))?;
        if !is_sql_ident(&col) || RUST_KW.contains(&col.as_str()) {
            return Err(err_val(path, src, idx, &node.location(), format!("invalid column name `{col}` in `validates`")));
        }
        columns.push(col);
    }
    let line = prism_util::node_token_span(idx, src, &child.loc).line;
    let mut tpl = ValidationRule { line, ..ValidationRule::default() };
    for (k, kloc, val) in &child.kw {
        match k.as_str() {
            "presence" => tpl.presence = parse_bool_or_msg_opt(path, src, val, idx, "presence", &mut tpl)?,
            "min_length" => tpl.min_length = Some(parse_nonneg_usize(path, src, val, idx, "min_length")?),
            "max_length" => tpl.max_length = Some(parse_nonneg_usize(path, src, val, idx, "max_length")?),
            "length" => parse_length_hash(path, src, val, idx, &mut tpl)?,
            "min" => { let (iv, fv) = parse_num_bound(path, src, val, idx, "min")?; tpl.min_i64 = iv; tpl.min_f64 = fv; }
            "max" => { let (iv, fv) = parse_num_bound(path, src, val, idx, "max")?; tpl.max_i64 = iv; tpl.max_f64 = fv; }
            "numericality" => parse_numericality_opt(path, src, val, idx, &mut tpl)?,
            "inclusion" => tpl.inclusion = Some(parse_list_opt(path, src, val, idx, "inclusion", &mut tpl)?),
            "exclusion" => tpl.exclusion = Some(parse_list_opt(path, src, val, idx, "exclusion", &mut tpl)?),
            "format" => parse_format_opt(path, src, val, idx, &mut tpl)?,
            "uniqueness" => parse_uniqueness_opt(path, src, val, idx, &mut tpl)?,
            "confirmation" => tpl.confirmation = parse_bool_or_msg_opt(path, src, val, idx, "confirmation", &mut tpl)?,
            "acceptance" => tpl.acceptance = parse_bool_or_msg_opt(path, src, val, idx, "acceptance", &mut tpl)?,
            "comparison" => parse_comparison_opt(path, src, val, idx, &mut tpl)?,
            "allow_nil" => tpl.allow_nil = prism_util::as_bool(val).ok_or_else(|| err_val(path, src, idx, &val.location(), "`allow_nil:` must be true or false"))?,
            "allow_blank" => tpl.allow_blank = prism_util::as_bool(val).ok_or_else(|| err_val(path, src, idx, &val.location(), "`allow_blank:` must be true or false"))?,
            "message" => tpl.message = Some(prism_util::as_string(val).ok_or_else(|| err_val(path, src, idx, &val.location(), "`message:` must be a static string"))?),
            "on" => tpl.on = parse_on_ctx(path, src, val, idx)?,
            "if" => tpl.if_cond = Some(parse_cond_name(path, src, val, idx, "if")?),
            "unless" => tpl.unless_cond = Some(parse_cond_name(path, src, val, idx, "unless")?),
            _ => return Err(err_val(path, src, idx, kloc, format!("unknown `validates` option `{k}`"))),
        }
    }
    Ok(columns.into_iter().map(|column| ValidationRule { column, ..tpl.clone() }).collect())
}

/// Parse a custom validator declaration `validate :method_name, on: :create, if: :pred`.
pub(crate) fn parse_validate_call(path: &str, src: &str, child: &DslCall<'_>, idx: &LineIndex) -> Result<CustomValidationSpec, CompileError> {
    if child.block.is_some() { return Err(err_val(path, src, idx, &child.loc, "`validate` takes a method symbol, not a block")); }
    if child.pos.len() != 1 { return Err(err_val(path, src, idx, &child.loc, "`validate` requires exactly one method name symbol")); }
    let method = prism_util::as_symbol_or_string(&child.pos[0]).ok_or_else(|| err_val(path, src, idx, &child.pos[0].location(), "`validate` method must be a snake_case symbol"))?;
    if !is_snake_ident(&method) || RUST_KW.contains(&method.as_str()) {
        return Err(err_val(path, src, idx, &child.pos[0].location(), format!("invalid custom validator method `{method}`")));
    }
    let mut on = ValidationContext::Any;
    let mut if_cond = None;
    let mut unless_cond = None;
    for (k, kloc, val) in &child.kw {
        match k.as_str() {
            "on" => on = parse_on_ctx(path, src, val, idx)?,
            "if" => if_cond = Some(parse_cond_name(path, src, val, idx, "if")?),
            "unless" => unless_cond = Some(parse_cond_name(path, src, val, idx, "unless")?),
            _ => return Err(err_val(path, src, idx, kloc, format!("unknown `validate` option `{k}`"))),
        }
    }
    let line = prism_util::node_token_span(idx, src, &child.loc).line;
    Ok(CustomValidationSpec { method, on, if_cond, unless_cond, line })
}

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

/// Collect all validation rules, custom validations, and methods for a model including concerns.
pub fn collect_model_validation_items<'a>(
    ir: &'a SqlIr,
    m: &'a ModelSpec,
) -> (Vec<&'a ValidationRule>, Vec<&'a CustomValidationSpec>, BTreeMap<&'a str, &'a ModelMethodSpec>) {
    let mut rules: Vec<&ValidationRule> = m.validations.iter().collect();
    let mut customs: Vec<&CustomValidationSpec> = m.custom_validations.iter().collect();
    let mut methods: BTreeMap<&str, &ModelMethodSpec> = m.methods.iter().filter(|mm| !mm.is_class).map(|mm| (mm.name.as_str(), mm)).collect();
    for inc in &m.includes {
        if let Some(c) = ir.concerns.iter().find(|c| &c.name == inc) {
            for v in &c.validations {
                if !rules.iter().any(|existing| *existing == v) { rules.push(v); }
            }
            for cv in &c.custom_validations {
                if !customs.iter().any(|existing| *existing == cv) { customs.push(cv); }
            }
            for mm in c.methods.iter().filter(|mm| !mm.is_class) {
                methods.entry(mm.name.as_str()).or_insert(mm);
            }
        }
    }
    (rules, customs, methods)
}

fn check_cond_target(
    path: &str, m: &ModelSpec, line: usize, cond: &str, own_cols: &BTreeSet<&str>,
    methods: &BTreeMap<&str, &ModelMethodSpec>, fields: &[crate::ir::RecordFieldSpec], diags: &mut Vec<Diagnostic>,
) {
    let col_base = cond.strip_suffix('?').unwrap_or(cond);
    if !own_cols.is_empty() && own_cols.contains(col_base) { return; }
    if let Some(mm) = methods.get(cond) {
        if !mm.params.is_empty() {
            diags.push(diag_line(path, line, "E-MODEL-VALIDATE", format!("validation condition `{cond}` on model `{}` must take zero arguments", m.name)));
        } else if let Err(reason) = crate::emit_validate::lower_ruby_predicate_body(&mm.body_source, fields) {
            diags.push(diag_line(path, mm.line, "E-MODEL-VALIDATE", format!("validation predicate `def {cond}` on model `{}`: {reason}", m.name)));
        }
        return;
    }
    if !own_cols.is_empty() {
        diags.push(diag_line(path, line, "E-MODEL-VALIDATE", format!("validation condition `{cond}` on model `{}` references unknown column or `def`", m.name)));
    }
}

/// Semantically validate all declarative and custom validations on `m`.
pub fn validate_model_rules(
    path: &str, ir: &SqlIr, m: &ModelSpec, _table_map: &BTreeMap<&str, &TableSpec>,
    own_cols: &BTreeSet<&str>, diags: &mut Vec<Diagnostic>,
) {
    let fields = model_table(m, ir.schema.as_ref()).map(table_to_record_fields).unwrap_or_default();
    let (rules, customs, methods) = collect_model_validation_items(ir, m);

    for v in rules {
        if !own_cols.is_empty() && !own_cols.contains(v.column.as_str()) {
            diags.push(diag_line(path, v.line, "E-MODEL-VALIDATE", format!("validates references unknown column `{}` on model `{}` (table `{}`)", v.column, m.name, m.table)));
        }
        if let (Some(lo), Some(hi)) = (v.min_length, v.max_length) {
            if lo > hi { diags.push(diag_line(path, v.line, "E-MODEL-VALIDATE", format!("validates `{}` on model `{}` has min_length ({lo}) > max_length ({hi})", v.column, m.name))); }
        }
        if let Some(ex) = v.exact_length {
            if v.min_length.is_some_and(|lo| ex < lo) || v.max_length.is_some_and(|hi| ex > hi) {
                diags.push(diag_line(path, v.line, "E-MODEL-VALIDATE", format!("validates `{}` on model `{}` has conflicting exact length ({ex})", v.column, m.name)));
            }
        }
        if let (Some(lo), Some(hi)) = (v.min_i64, v.max_i64) {
            if lo > hi { diags.push(diag_line(path, v.line, "E-MODEL-VALIDATE", format!("validates `{}` on model `{}` has min ({lo}) > max ({hi})", v.column, m.name))); }
        }
        if let (Some(lo), Some(hi)) = (v.min_f64, v.max_f64) {
            if lo > hi { diags.push(diag_line(path, v.line, "E-MODEL-VALIDATE", format!("validates `{}` on model `{}` has min ({lo}) > max ({hi})", v.column, m.name))); }
        }
        if let Some(ref u) = v.uniqueness {
            for sc in &u.scope {
                if !own_cols.is_empty() && !own_cols.contains(sc.as_str()) {
                    diags.push(diag_line(path, v.line, "E-MODEL-VALIDATE", format!("validates uniqueness on `{}` references unknown scope column `{sc}` on table `{}`", v.column, m.table)));
                }
            }
        }
        for cmp in &v.comparisons {
            if let ComparisonTarget::Column(ref target_col) = cmp.target {
                if !own_cols.is_empty() && !own_cols.contains(target_col.as_str()) {
                    diags.push(diag_line(path, v.line, "E-MODEL-VALIDATE", format!("validates comparison on `{}` references unknown target column `{target_col}` on table `{}`", v.column, m.table)));
                }
            }
        }
        if let Some(ref cond) = v.if_cond { check_cond_target(path, m, v.line, cond, own_cols, &methods, &fields, diags); }
        if let Some(ref cond) = v.unless_cond { check_cond_target(path, m, v.line, cond, own_cols, &methods, &fields, diags); }
    }

    for cv in customs {
        match methods.get(cv.method.as_str()) {
            None => diags.push(diag_line(path, cv.line, "E-MODEL-VALIDATE", format!("validate `:{}` on model `{}` references unknown instance method", cv.method, m.name))),
            Some(mm) if !mm.params.is_empty() => diags.push(diag_line(path, cv.line, "E-MODEL-VALIDATE", format!("validate `:{}` on model `{}` must take zero arguments", cv.method, m.name))),
            Some(mm) => {
                if let Err(reason) = crate::emit_validate::lower_custom_validator_body(&mm.body_source, &fields) {
                    diags.push(diag_line(path, mm.line, "E-MODEL-VALIDATE", format!("custom validator `def {}` on model `{}`: {reason}", cv.method, m.name)));
                }
            }
        }
        if let Some(ref cond) = cv.if_cond { check_cond_target(path, m, cv.line, cond, own_cols, &methods, &fields, diags); }
        if let Some(ref cond) = cv.unless_cond { check_cond_target(path, m, cv.line, cond, own_cols, &methods, &fields, diags); }
    }
}
