use crate::body::match_expr::{is_copy_type, LoweredPattern, MatchCoverage, MatchScrutineeMode};
use crate::body::types::is_string_like;
use crate::body::{rust_string_literal, BodyCompiler};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::prism_util;
use crate::types::Type;
use std::collections::BTreeSet;

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn lower_match_pattern(
        &self,
        node: &ruby_prism::Node<'a>,
        ty: &Type,
        mode: MatchScrutineeMode,
        in_alternation: bool,
        in_struct_field: bool,
        seen_bindings: &mut BTreeSet<String>,
        field_counter: &mut usize,
    ) -> Result<LoweredPattern, CompileError> {
        // Unwrap single parenthesized pattern e.g. `in (1 | 2)`
        if let Some(parens) = node.as_parentheses_node() {
            let Some(body) = parens.body() else {
                return Err(self.bad(&parens.location(), "empty parenthesized pattern"));
            };
            let inner = if let Some(stmts) = body.as_statements_node() {
                let mut iter = stmts.body().iter();
                let Some(first) = iter.next() else {
                    return Err(self.bad(&parens.location(), "empty parenthesized pattern"));
                };
                if iter.next().is_some() {
                    return Err(self.bad(&parens.location(), "parenthesized pattern must contain one pattern"));
                }
                first
            } else {
                body
            };
            return self.lower_match_pattern(
                &inner,
                ty,
                mode,
                in_alternation,
                in_struct_field,
                seen_bindings,
                field_counter,
            );
        }

        let loc = node.location();

        // Wildcard / variable binding: `_` or `x`
        if let Some(lvt) = node.as_local_variable_target_node() {
            let name = String::from_utf8_lossy(lvt.name().as_slice()).into_owned();
            if name == "_" {
                return Ok(LoweredPattern {
                    rust_pat: "_".to_string(),
                    bindings: Vec::new(),
                    extra_guards: Vec::new(),
                    coverage: MatchCoverage::wildcard(),
                    irrefutable: true,
                });
            }
            if in_alternation {
                return Err(self.bad(
                    &loc,
                    format!("variable binding `{name}` is not allowed inside an alternation pattern (`|`)"),
                ));
            }
            if !seen_bindings.insert(name.clone()) {
                return Err(self.bad(
                    &loc,
                    format!("duplicate pattern binding `{name}` in `in` arm"),
                ));
            }
            if let Type::Opt(inner) = ty {
                let needs_to_string = !in_struct_field && mode == MatchScrutineeMode::OptStrRef;
                return Ok(LoweredPattern {
                    rust_pat: format!("Some({name})"),
                    bindings: vec![(name, (**inner).clone(), needs_to_string)],
                    extra_guards: Vec::new(),
                    coverage: MatchCoverage::opt_some_irrefutable(),
                    irrefutable: false,
                });
            }
            let needs_to_string = !in_struct_field && mode == MatchScrutineeMode::StrRef;
            return Ok(LoweredPattern {
                rust_pat: name.clone(),
                bindings: vec![(name, ty.clone(), needs_to_string)],
                extra_guards: Vec::new(),
                coverage: MatchCoverage::wildcard(),
                irrefutable: true,
            });
        }

        // Alternation pattern: `p1 | p2`
        if let Some(alt) = node.as_alternation_pattern_node() {
            if in_struct_field && (is_string_like(ty) || ty.unwrap_opt().is_some_and(is_string_like)) {
                return self.lower_struct_string_field_pattern(node, ty, field_counter);
            }
            let left = self.lower_match_pattern(
                &alt.left(),
                ty,
                mode,
                true,
                in_struct_field,
                seen_bindings,
                field_counter,
            )?;
            let right = self.lower_match_pattern(
                &alt.right(),
                ty,
                mode,
                true,
                in_struct_field,
                seen_bindings,
                field_counter,
            )?;
            if !left.extra_guards.is_empty() || !right.extra_guards.is_empty() {
                return Err(self.bad(
                    &loc,
                    "alternation of struct patterns with string-literal fields is not supported",
                ));
            }
            let mut cov = left.coverage;
            cov.merge(&right.coverage);
            return Ok(LoweredPattern {
                rust_pat: format!("{} | {}", left.rust_pat, right.rust_pat),
                bindings: Vec::new(),
                extra_guards: Vec::new(),
                coverage: cov,
                irrefutable: left.irrefutable || right.irrefutable,
            });
        }

        // `nil` pattern
        if node.as_nil_node().is_some() {
            if matches!(ty, Type::Opt(_)) {
                return Ok(LoweredPattern {
                    rust_pat: "None".to_string(),
                    bindings: Vec::new(),
                    extra_guards: Vec::new(),
                    coverage: MatchCoverage::opt_none(),
                    irrefutable: false,
                });
            }
            return Err(self.bad(
                &loc,
                format!("`in nil` pattern is only valid on an optional type, got `{}`", ty.rust_type()),
            ));
        }

        // Struct-field string / Option<String> literal or symbol patterns need a ref temp + guard
        if in_struct_field && (is_string_like(ty) || ty.unwrap_opt().is_some_and(is_string_like)) {
            return self.lower_struct_string_field_pattern(node, ty, field_counter);
        }

        // Option wrapping for non-nil / non-wildcard / non-var patterns
        if let Type::Opt(inner) = ty {
            let inner_mode = if is_string_like(inner) {
                MatchScrutineeMode::StrRef
            } else if is_copy_type(inner) {
                MatchScrutineeMode::Direct
            } else {
                MatchScrutineeMode::OwnedClone
            };
            let sub = self.lower_match_pattern(
                node,
                inner,
                inner_mode,
                in_alternation,
                false,
                seen_bindings,
                field_counter,
            )?;
            let mut cov = MatchCoverage::default();
            if sub.irrefutable {
                cov.opt_some_irrefutable = true;
            } else {
                cov.bool_true = sub.coverage.bool_true;
                cov.bool_false = sub.coverage.bool_false;
                cov.enum_variants = sub.coverage.enum_variants;
            }
            return Ok(LoweredPattern {
                rust_pat: format!("Some({})", sub.rust_pat),
                bindings: sub.bindings,
                extra_guards: sub.extra_guards,
                coverage: cov,
                irrefutable: false,
            });
        }

        // Result / TaggedEnum patterns
        if let Some(pat) = self.try_lower_sum_pattern(node, ty, in_alternation, seen_bindings, field_counter)? {
            return Ok(pat);
        }

        // Bool literals
        if let Some(b) = prism_util::as_bool(node) {
            if *ty != Type::bool() {
                return Err(self.bad(
                    &loc,
                    format!("boolean pattern `{b}` does not match subject of type `{}`", ty.rust_type()),
                ));
            }
            return Ok(LoweredPattern {
                rust_pat: b.to_string(),
                bindings: Vec::new(),
                extra_guards: Vec::new(),
                coverage: if b {
                    MatchCoverage::bool_true()
                } else {
                    MatchCoverage::bool_false()
                },
                irrefutable: false,
            });
        }

        // Integer literals (including negative integers)
        if let Some(n) = prism_util::as_i64(node) {
            if !ty.is_int() {
                return Err(self.bad(
                    &loc,
                    format!("integer pattern `{n}` does not match subject of type `{}`", ty.rust_type()),
                ));
            }
            if *ty == Type::i32() && i32::try_from(n).is_err() {
                return Err(self.bad(&loc, format!("integer pattern `{n}` overflows i32")));
            }
            return Ok(LoweredPattern {
                rust_pat: n.to_string(),
                bindings: Vec::new(),
                extra_guards: Vec::new(),
                coverage: MatchCoverage::default(),
                irrefutable: false,
            });
        }

        // String literals
        if let Some(s) = prism_util::as_string(node) {
            if !is_string_like(ty) {
                return Err(self.bad(
                    &loc,
                    format!("string pattern does not match subject of type `{}`", ty.rust_type()),
                ));
            }
            let mut cov = MatchCoverage::default();
            if let Type::Enum { values, .. } = ty {
                if !values.iter().any(|v| v == &s) {
                    return Err(self.bad_suggest(
                        &loc,
                        format!("unknown enum variant `{s}` in `in` pattern"),
                        &s,
                        values.iter().map(String::as_str),
                    ));
                }
                cov.enum_variants.insert(s.clone());
            }
            return Ok(LoweredPattern {
                rust_pat: rust_string_literal(&s),
                bindings: Vec::new(),
                extra_guards: Vec::new(),
                coverage: cov,
                irrefutable: false,
            });
        }

        // Enum symbol literals: `:variant`
        if let Some(sym) = prism_util::as_symbol(node) {
            if let Type::Enum { values, .. } = ty {
                if !values.iter().any(|v| v == &sym) {
                    return Err(self.bad_suggest(
                        &loc,
                        format!("unknown enum variant `:{sym}` in `in` pattern"),
                        &sym,
                        values.iter().map(String::as_str),
                    ));
                }
                let mut cov = MatchCoverage::default();
                cov.enum_variants.insert(sym.clone());
                return Ok(LoweredPattern {
                    rust_pat: rust_string_literal(&sym),
                    bindings: Vec::new(),
                    extra_guards: Vec::new(),
                    coverage: cov,
                    irrefutable: false,
                });
            }
            return Err(self.bad(
                &loc,
                format!(
                    "symbol pattern `:{sym}` is only allowed when matching an enum, got `{}`",
                    ty.rust_type()
                ),
            ));
        }

        // Struct destructuring: `in { field: pat, other: }`
        if let Some(hp) = node.as_hash_pattern_node() {
            let Type::Struct(struct_name) = ty else {
                return Err(self.bad(
                    &loc,
                    format!("hash/struct pattern requires a struct subject, got `{}`", ty.rust_type()),
                ));
            };
            if hp.constant().is_some() {
                return Err(self.bad(
                    &loc,
                    "typed hash patterns are not supported; match struct fields directly with `{ field: ... }`",
                ));
            }
            if hp.rest().is_some() {
                return Err(self.bad(
                    &loc,
                    "rest patterns (`**rest`) are not supported in struct pattern matching",
                ));
            }
            let Some(fields) = self.config.structs.get(struct_name).cloned() else {
                return Err(self.bad(
                    &loc,
                    format!("unknown struct `{struct_name}` in pattern"),
                ));
            };
            let field_names: Vec<&str> = fields.iter().map(|(f, _)| f.as_str()).collect();
            let mut seen_fields = BTreeSet::new();
            let mut rust_fields = Vec::new();
            let mut bindings = Vec::new();
            let mut extra_guards = Vec::new();
            let mut all_irrefutable = true;

            for el in hp.elements().iter() {
                let Some(assoc) = el.as_assoc_node() else {
                    return Err(self.bad(&el.location(), "unsupported element in struct pattern"));
                };
                let Some(fname) = prism_util::as_symbol_or_string(&assoc.key()) else {
                    return Err(self.bad(&assoc.key().location(), "struct pattern field key must be a symbol"));
                };
                let Some((_, fty)) = fields.iter().find(|(f, _)| f == &fname) else {
                    return Err(self.bad_suggest(
                        &assoc.key().location(),
                        format!("unknown field `{fname}` on struct `{struct_name}`"),
                        &fname,
                        field_names.iter().copied(),
                    ));
                };
                if !seen_fields.insert(fname.clone()) {
                    return Err(self.bad(
                        &assoc.key().location(),
                        format!("duplicate field `{fname}` in struct pattern"),
                    ));
                }
                let val_node = assoc.value();
                if val_node.as_implicit_node().is_some() {
                    // Shorthand `in { x:, y: }` binds local variable with the field's name.
                    if in_alternation {
                        return Err(self.bad(
                            &val_node.location(),
                            format!("variable binding `{fname}` is not allowed inside an alternation pattern (`|`)"),
                        ));
                    }
                    if !seen_bindings.insert(fname.clone()) {
                        return Err(self.bad(
                            &val_node.location(),
                            format!("duplicate pattern binding `{fname}` in `in` arm"),
                        ));
                    }
                    rust_fields.push(fname.clone());
                    bindings.push((fname, fty.clone(), false));
                } else {
                    let fmode = if is_copy_type(fty) {
                        MatchScrutineeMode::Direct
                    } else {
                        MatchScrutineeMode::OwnedClone
                    };
                    let sub = self.lower_match_pattern(
                        &val_node,
                        fty,
                        fmode,
                        in_alternation,
                        true,
                        seen_bindings,
                        field_counter,
                    )?;
                    if !sub.irrefutable {
                        all_irrefutable = false;
                    }
                    if sub.rust_pat == fname {
                        rust_fields.push(fname);
                    } else {
                        rust_fields.push(format!("{fname}: {}", sub.rust_pat));
                    }
                    bindings.extend(sub.bindings);
                    extra_guards.extend(sub.extra_guards);
                }
            }

            let pat_inner = if rust_fields.is_empty() {
                "..".to_string()
            } else if seen_fields.len() < fields.len() {
                format!("{}, ..", rust_fields.join(", "))
            } else {
                rust_fields.join(", ")
            };
            let cov = if all_irrefutable {
                MatchCoverage::wildcard()
            } else {
                MatchCoverage::default()
            };
            return Ok(LoweredPattern {
                rust_pat: format!("{struct_name} {{ {pat_inner} }}"),
                bindings,
                extra_guards,
                coverage: cov,
                irrefutable: all_irrefutable,
            });
        }

        Err(self.bad(
            &loc,
            "unsupported pattern in `case/in` (supported: literals, `:variant`, `nil`, `_`, variable capture, `|`, and struct `{ field: ... }`)",
        ))
    }

    fn lower_struct_string_field_pattern(
        &self,
        node: &ruby_prism::Node<'a>,
        ty: &Type,
        field_counter: &mut usize,
    ) -> Result<LoweredPattern, CompileError> {
        let idx = *field_counter;
        *field_counter += 1;
        let tmp = format!("__f{idx}");

        if let Type::Opt(inner) = ty {
            let mut allow_none = false;
            let mut lits = Vec::new();
            self.collect_string_field_lits(node, inner, true, &mut allow_none, &mut lits)?;
            if allow_none {
                let mut alts = vec!["None".to_string()];
                for l in &lits {
                    alts.push(format!("Some({})", rust_string_literal(l)));
                }
                return Ok(LoweredPattern {
                    rust_pat: format!("ref {tmp}"),
                    bindings: Vec::new(),
                    extra_guards: vec![format!("matches!({tmp}.as_deref(), {})", alts.join(" | "))],
                    coverage: MatchCoverage::default(),
                    irrefutable: false,
                });
            }
            let guard = if lits.len() == 1 {
                format!("{tmp}.as_str() == {}", rust_string_literal(&lits[0]))
            } else {
                let joined: Vec<String> = lits.iter().map(|s| rust_string_literal(s)).collect();
                format!("matches!({tmp}.as_str(), {})", joined.join(" | "))
            };
            return Ok(LoweredPattern {
                rust_pat: format!("Some(ref {tmp})"),
                bindings: Vec::new(),
                extra_guards: vec![guard],
                coverage: MatchCoverage::default(),
                irrefutable: false,
            });
        }

        let mut allow_none = false;
        let mut lits = Vec::new();
        self.collect_string_field_lits(node, ty, false, &mut allow_none, &mut lits)?;
        let guard = if lits.len() == 1 {
            format!("{tmp}.as_str() == {}", rust_string_literal(&lits[0]))
        } else {
            let joined: Vec<String> = lits.iter().map(|s| rust_string_literal(s)).collect();
            format!("matches!({tmp}.as_str(), {})", joined.join(" | "))
        };
        Ok(LoweredPattern {
            rust_pat: format!("ref {tmp}"),
            bindings: Vec::new(),
            extra_guards: vec![guard],
            coverage: MatchCoverage::default(),
            irrefutable: false,
        })
    }

    fn collect_string_field_lits(
        &self,
        node: &ruby_prism::Node<'a>,
        str_ty: &Type,
        allow_nil: bool,
        saw_nil: &mut bool,
        lits: &mut Vec<String>,
    ) -> Result<(), CompileError> {
        if let Some(parens) = node.as_parentheses_node() {
            let Some(body) = parens.body() else {
                return Err(self.bad(&parens.location(), "empty parenthesized pattern"));
            };
            let inner = if let Some(stmts) = body.as_statements_node() {
                let mut iter = stmts.body().iter();
                let Some(first) = iter.next() else {
                    return Err(self.bad(&parens.location(), "empty parenthesized pattern"));
                };
                if iter.next().is_some() {
                    return Err(self.bad(
                        &parens.location(),
                        "parenthesized pattern must contain one pattern",
                    ));
                }
                first
            } else {
                body
            };
            return self.collect_string_field_lits(&inner, str_ty, allow_nil, saw_nil, lits);
        }
        if let Some(alt) = node.as_alternation_pattern_node() {
            self.collect_string_field_lits(&alt.left(), str_ty, allow_nil, saw_nil, lits)?;
            self.collect_string_field_lits(&alt.right(), str_ty, allow_nil, saw_nil, lits)?;
            return Ok(());
        }
        if node.as_nil_node().is_some() {
            if allow_nil {
                *saw_nil = true;
                return Ok(());
            }
            return Err(self.bad(
                &node.location(),
                "`nil` pattern is only valid on an optional field",
            ));
        }
        if let Some(s) = prism_util::as_string(node) {
            if let Type::Enum { values, .. } = str_ty {
                if !values.iter().any(|v| v == &s) {
                    return Err(self.bad_suggest(
                        &node.location(),
                        format!("unknown enum variant `{s}` in struct field pattern"),
                        &s,
                        values.iter().map(String::as_str),
                    ));
                }
            }
            lits.push(s);
            return Ok(());
        }
        if let Some(sym) = prism_util::as_symbol(node) {
            if let Type::Enum { values, .. } = str_ty {
                if !values.iter().any(|v| v == &sym) {
                    return Err(self.bad_suggest(
                        &node.location(),
                        format!("unknown enum variant `:{sym}` in struct field pattern"),
                        &sym,
                        values.iter().map(String::as_str),
                    ));
                }
                lits.push(sym);
                return Ok(());
            }
            return Err(self.bad(
                &node.location(),
                format!("symbol pattern `:{sym}` is only allowed on an enum field"),
            ));
        }
        Err(self.bad(
            &node.location(),
            "unsupported pattern for string field (expected string literal, enum symbol, `_`, or variable binding)",
        ))
    }
}
