use crate::body::match_expr::{is_copy_type, LoweredPattern, MatchCoverage, MatchScrutineeMode};
use crate::body::BodyCompiler;
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::prism_util;
use crate::type_defs::EnumPayload;
use crate::types::Type;
use std::collections::BTreeSet;

fn extract_const_path(node: &ruby_prism::Node<'_>) -> Option<(String, String)> {
    let cp = node.as_constant_path_node()?;
    let parent = cp.parent()?.as_constant_read_node()?;
    let enum_name = String::from_utf8_lossy(parent.name().as_slice()).into_owned();
    let vname = String::from_utf8_lossy(cp.name()?.as_slice()).into_owned();
    Some((enum_name, vname))
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn check_sum_exhaustiveness(
        &self,
        loc: &ruby_prism::Location<'_>,
        subj_ty: &Type,
        cov: &MatchCoverage,
    ) -> Option<Result<(bool, bool), CompileError>> {
        match subj_ty {
            Type::Result(_, _) => {
                if cov.res_ok_irrefutable && cov.res_err_irrefutable {
                    return Some(Ok((true, false)));
                }
                let missing = match (cov.res_ok_irrefutable, cov.res_err_irrefutable) {
                    (false, false) => "`in Ok(_)` and `in Err(_)`",
                    (false, true) => "`in Ok(_)`",
                    (true, false) => "`in Err(_)`",
                    (true, true) => unreachable!(),
                };
                Some(Err(self.bad(
                    loc,
                    format!("non-exhaustive `case/in` on Result: missing {missing} (or an `else` branch)"),
                )))
            }
            Type::TaggedEnum(name) => {
                let Some(spec) = self.config.tagged_enums.get(name) else {
                    return Some(Err(self.bad(loc, format!("unknown tagged enum `{name}`"))));
                };
                let missing: Vec<String> = spec
                    .variants
                    .iter()
                    .filter(|v| !cov.enum_variants.contains(&v.name))
                    .map(|v| format!("`{name}::{}`", v.name))
                    .collect();
                if missing.is_empty() {
                    return Some(Ok((true, false)));
                }
                Some(Err(self.bad(
                    loc,
                    format!(
                        "non-exhaustive `case/in` on enum `{name}`: missing variant(s) {} (or an `else` branch)",
                        missing.join(", ")
                    ),
                )))
            }
            _ => None,
        }
    }

    pub(super) fn is_sum_rust_exhaustive(&self, subj_ty: &Type, cov: &MatchCoverage) -> bool {
        match subj_ty {
            Type::Result(_, _) => cov.res_ok_irrefutable && cov.res_err_irrefutable,
            Type::TaggedEnum(name) => self.config.tagged_enums.get(name).is_some_and(|spec| {
                !spec.variants.is_empty()
                    && spec.variants.iter().all(|v| cov.enum_variants.contains(&v.name))
            }),
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_lower_sum_pattern(
        &self,
        node: &ruby_prism::Node<'a>,
        ty: &Type,
        in_alternation: bool,
        seen_bindings: &mut BTreeSet<String>,
        field_counter: &mut usize,
    ) -> Result<Option<LoweredPattern>, CompileError> {
        match ty {
            Type::Result(ok_ty, err_ty) => self
                .lower_result_pattern(node, ok_ty, err_ty, in_alternation, seen_bindings, field_counter)
                .map(Some),
            Type::TaggedEnum(enum_name) => self
                .lower_tagged_enum_pattern(node, enum_name, in_alternation, seen_bindings, field_counter)
                .map(Some),
            _ => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_result_pattern(
        &self,
        node: &ruby_prism::Node<'a>,
        ok_ty: &Type,
        err_ty: &Type,
        in_alternation: bool,
        seen_bindings: &mut BTreeSet<String>,
        field_counter: &mut usize,
    ) -> Result<LoweredPattern, CompileError> {
        let loc = node.location();
        let Some(ap) = node.as_array_pattern_node() else {
            return Err(self.bad(
                &loc,
                "expected `Ok(pat)` or `Err(pat)` pattern when matching on `Result`",
            ));
        };
        let Some(const_node) = ap.constant() else {
            return Err(self.bad(&loc, "expected `Ok(pat)` or `Err(pat)` pattern when matching on `Result`"));
        };
        let Some(cr) = const_node.as_constant_read_node() else {
            return Err(self.bad(&const_node.location(), "expected `Ok` or `Err` pattern on `Result`"));
        };
        let cname = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
        let (is_ok, payload_ty) = match cname.as_str() {
            "Ok" => (true, ok_ty),
            "Err" => (false, err_ty),
            _ => {
                return Err(self.bad_suggest(
                    &cr.location(),
                    format!("unknown Result pattern `{cname}` (expected `Ok` or `Err`)"),
                    &cname,
                    ["Ok", "Err"],
                ));
            }
        };
        if ap.rest().is_some() || !ap.posts().is_empty() {
            return Err(self.bad(&loc, format!("`{cname}` pattern does not support rest (`*`) patterns")));
        }
        let reqs: Vec<_> = ap.requireds().iter().collect();
        if reqs.len() != 1 {
            return Err(self.bad(
                &loc,
                format!("`{cname}` pattern expects exactly 1 sub-pattern, got {}", reqs.len()),
            ));
        }
        let pmode = if is_copy_type(payload_ty) {
            MatchScrutineeMode::Direct
        } else {
            MatchScrutineeMode::OwnedClone
        };
        let sub = self.lower_match_pattern(
            &reqs[0],
            payload_ty,
            pmode,
            in_alternation,
            true,
            seen_bindings,
            field_counter,
        )?;
        let mut cov = MatchCoverage::default();
        if sub.irrefutable {
            if is_ok {
                cov.res_ok_irrefutable = true;
            } else {
                cov.res_err_irrefutable = true;
            }
        }
        Ok(LoweredPattern {
            rust_pat: format!("{cname}({})", sub.rust_pat),
            bindings: sub.bindings,
            extra_guards: sub.extra_guards,
            coverage: cov,
            irrefutable: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_tagged_enum_pattern(
        &self,
        node: &ruby_prism::Node<'a>,
        enum_name: &str,
        in_alternation: bool,
        seen_bindings: &mut BTreeSet<String>,
        field_counter: &mut usize,
    ) -> Result<LoweredPattern, CompileError> {
        let loc = node.location();
        let Some(spec) = self.config.tagged_enums.get(enum_name).cloned() else {
            return Err(self.bad(&loc, format!("unknown tagged enum `{enum_name}` in pattern")));
        };

        // Unit variant: `in Msg::Quit`
        if let Some((pat_enum, vname)) = extract_const_path(node) {
            if pat_enum != enum_name {
                return Err(self.bad(
                    &loc,
                    format!("pattern enum `{pat_enum}` does not match subject enum `{enum_name}`"),
                ));
            }
            let Some(variant) = spec.find_variant(&vname) else {
                return Err(self.bad_suggest(
                    &loc,
                    format!("unknown variant `{vname}` on enum `{enum_name}`"),
                    &vname,
                    spec.variant_names(),
                ));
            };
            if !matches!(variant.payload, EnumPayload::Unit) {
                return Err(self.bad(
                    &loc,
                    format!("variant `{enum_name}::{vname}` has a payload and must be destructured"),
                ));
            }
            let mut cov = MatchCoverage::default();
            cov.enum_variants.insert(vname.clone());
            return Ok(LoweredPattern {
                rust_pat: format!("{enum_name}::{vname}"),
                bindings: Vec::new(),
                extra_guards: Vec::new(),
                coverage: cov,
                irrefutable: false,
            });
        }

        // Tuple variant: `in Msg::Tick(n)`
        if let Some(ap) = node.as_array_pattern_node() {
            let Some(const_node) = ap.constant() else {
                return Err(self.bad(&loc, format!("expected `{enum_name}::Variant(...)` pattern")));
            };
            let Some((pat_enum, vname)) = extract_const_path(&const_node) else {
                return Err(self.bad(&const_node.location(), format!("expected `{enum_name}::Variant(...)` pattern")));
            };
            if pat_enum != enum_name {
                return Err(self.bad(
                    &const_node.location(),
                    format!("pattern enum `{pat_enum}` does not match subject enum `{enum_name}`"),
                ));
            }
            let Some(variant) = spec.find_variant(&vname) else {
                return Err(self.bad_suggest(
                    &const_node.location(),
                    format!("unknown variant `{vname}` on enum `{enum_name}`"),
                    &vname,
                    spec.variant_names(),
                ));
            };
            if ap.rest().is_some() || !ap.posts().is_empty() {
                return Err(self.bad(&loc, "rest patterns (`*rest`) are not supported in enum variant patterns"));
            }
            let reqs: Vec<_> = ap.requireds().iter().collect();
            let EnumPayload::Tuple(field_tys) = &variant.payload else {
                if matches!(variant.payload, EnumPayload::Unit) && reqs.is_empty() {
                    let mut cov = MatchCoverage::default();
                    cov.enum_variants.insert(vname.clone());
                    return Ok(LoweredPattern {
                        rust_pat: format!("{enum_name}::{vname}"),
                        bindings: Vec::new(),
                        extra_guards: Vec::new(),
                        coverage: cov,
                        irrefutable: false,
                    });
                }
                return Err(self.bad(
                    &loc,
                    format!("variant `{enum_name}::{vname}` is not a tuple variant"),
                ));
            };
            if reqs.len() != field_tys.len() {
                return Err(self.bad(
                    &loc,
                    format!(
                        "tuple variant `{enum_name}::{vname}` has {} field(s), pattern has {}",
                        field_tys.len(),
                        reqs.len()
                    ),
                ));
            }
            let mut rust_parts = Vec::with_capacity(reqs.len());
            let mut bindings = Vec::new();
            let mut extra_guards = Vec::new();
            let mut all_irrefutable = true;
            for (sub_node, fty) in reqs.iter().zip(field_tys.iter()) {
                let fmode = if is_copy_type(fty) {
                    MatchScrutineeMode::Direct
                } else {
                    MatchScrutineeMode::OwnedClone
                };
                let sub = self.lower_match_pattern(
                    sub_node,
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
                rust_parts.push(sub.rust_pat);
                bindings.extend(sub.bindings);
                extra_guards.extend(sub.extra_guards);
            }
            let mut cov = MatchCoverage::default();
            if all_irrefutable {
                cov.enum_variants.insert(vname.clone());
            }
            return Ok(LoweredPattern {
                rust_pat: format!("{enum_name}::{vname}({})", rust_parts.join(", ")),
                bindings,
                extra_guards,
                coverage: cov,
                irrefutable: false,
            });
        }

        // Struct variant: `in Msg::Resize(w:, h:)` or `in Msg::Resize(w: 80, h: h)`
        if let Some(hp) = node.as_hash_pattern_node() {
            let Some(const_node) = hp.constant() else {
                return Err(self.bad(&loc, format!("expected `{enum_name}::Variant(...)` pattern")));
            };
            let Some((pat_enum, vname)) = extract_const_path(&const_node) else {
                return Err(self.bad(&const_node.location(), format!("expected `{enum_name}::Variant(...)` pattern")));
            };
            if pat_enum != enum_name {
                return Err(self.bad(
                    &const_node.location(),
                    format!("pattern enum `{pat_enum}` does not match subject enum `{enum_name}`"),
                ));
            }
            let Some(variant) = spec.find_variant(&vname) else {
                return Err(self.bad_suggest(
                    &const_node.location(),
                    format!("unknown variant `{vname}` on enum `{enum_name}`"),
                    &vname,
                    spec.variant_names(),
                ));
            };
            if hp.rest().is_some() {
                return Err(self.bad(&loc, "rest patterns (`**rest`) are not supported in enum variant patterns"));
            }
            let EnumPayload::Struct(fields) = &variant.payload else {
                return Err(self.bad(
                    &loc,
                    format!("variant `{enum_name}::{vname}` is not a struct variant"),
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
                    return Err(self.bad(&el.location(), "unsupported element in enum struct pattern"));
                };
                let Some(fname) = prism_util::as_symbol_or_string(&assoc.key()) else {
                    return Err(self.bad(&assoc.key().location(), "enum pattern field key must be a symbol"));
                };
                let Some((_, fty)) = fields.iter().find(|(f, _)| f == &fname) else {
                    return Err(self.bad_suggest(
                        &assoc.key().location(),
                        format!("unknown field `{fname}` on variant `{enum_name}::{vname}`"),
                        &fname,
                        field_names.iter().copied(),
                    ));
                };
                if !seen_fields.insert(fname.clone()) {
                    return Err(self.bad(
                        &assoc.key().location(),
                        format!("duplicate field `{fname}` in `{enum_name}::{vname}` pattern"),
                    ));
                }
                let val_node = assoc.value();
                if val_node.as_implicit_node().is_some() {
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
            let mut cov = MatchCoverage::default();
            if all_irrefutable {
                cov.enum_variants.insert(vname.clone());
            }
            return Ok(LoweredPattern {
                rust_pat: format!("{enum_name}::{vname} {{ {pat_inner} }}"),
                bindings,
                extra_guards,
                coverage: cov,
                irrefutable: false,
            });
        }

        Err(self.bad(
            &loc,
            format!("expected `{enum_name}::Variant` pattern when matching on enum `{enum_name}`"),
        ))
    }
}
