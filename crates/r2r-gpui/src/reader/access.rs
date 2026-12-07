use std::collections::BTreeSet;

/// State field reads/writes and IO/extern calls discovered in a Prism AST subtree.
#[derive(Debug, Default)]
pub struct StateAccess {
    pub reads: BTreeSet<String>,
    pub writes: BTreeSet<String>,
    pub has_io: bool,
}

/// Walk a Prism AST node to record `@field` reads, writes (including `@list << ...` and
/// `@list[k].f = ...`), and external IO/binding calls.
pub fn scan_state_access(node: &ruby_prism::Node<'_>) -> StateAccess {
    let mut acc = StateAccess::default();
    walk_access(node, &mut acc);
    acc
}

fn ivar_root_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(iv) = node.as_instance_variable_read_node() {
        let raw = String::from_utf8_lossy(iv.name().as_slice());
        return Some(raw.strip_prefix('@').unwrap_or(&raw).to_string());
    }
    if let Some(call) = node.as_call_node() {
        if let Some(recv) = call.receiver() {
            return ivar_root_name(&recv);
        }
    }
    None
}

fn is_mutating_method(name: &str) -> bool {
    if matches!(name, "<<" | "push" | "pop" | "clear" | "delete" | "delete_at" | "insert" | "[]=") {
        return true;
    }
    name.ends_with('=') && !matches!(name, "==" | "!=" | "<=" | ">=" | "===")
}

fn walk_access(node: &ruby_prism::Node<'_>, acc: &mut StateAccess) {
    if let Some(iv) = node.as_instance_variable_read_node() {
        let raw = String::from_utf8_lossy(iv.name().as_slice());
        acc.reads.insert(raw.strip_prefix('@').unwrap_or(&raw).to_string());
        return;
    }
    if let Some(iv) = node.as_instance_variable_write_node() {
        let raw = String::from_utf8_lossy(iv.name().as_slice());
        acc.writes.insert(raw.strip_prefix('@').unwrap_or(&raw).to_string());
        walk_access(&iv.value(), acc);
        return;
    }
    if let Some(iv) = node.as_instance_variable_operator_write_node() {
        let raw = String::from_utf8_lossy(iv.name().as_slice());
        let name = raw.strip_prefix('@').unwrap_or(&raw).to_string();
        acc.reads.insert(name.clone());
        acc.writes.insert(name);
        walk_access(&iv.value(), acc);
        return;
    }
    if let Some(stmts) = node.as_statements_node() {
        for s in stmts.body().iter() {
            walk_access(&s, acc);
        }
        return;
    }
    if let Some(call) = node.as_call_node() {
        let mname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        if let Some(recv) = call.receiver() {
            if is_mutating_method(&mname) {
                if let Some(root) = ivar_root_name(&recv) {
                    acc.writes.insert(root);
                }
            }
            if let Some(cr) = recv.as_constant_read_node() {
                let cname = String::from_utf8_lossy(cr.name().as_slice());
                if mname != "new" && !cname.is_empty() {
                    acc.has_io = true;
                }
            }
            walk_access(&recv, acc);
        } else if matches!(mname.as_str(), "load" | "save" | "fetch" | "read_file" | "write_file") {
            acc.has_io = true;
        }
        if let Some(args) = call.arguments() {
            for a in args.arguments().iter() {
                walk_access(&a, acc);
            }
        }
        if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
            if let Some(body) = blk.body() {
                walk_access(&body, acc);
            }
        }
        return;
    }
    if let Some(ifn) = node.as_if_node() {
        walk_access(&ifn.predicate(), acc);
        if let Some(st) = ifn.statements() {
            for s in st.body().iter() {
                walk_access(&s, acc);
            }
        }
        if let Some(sub) = ifn.subsequent() {
            walk_access(&sub, acc);
        }
        return;
    }
    if let Some(un) = node.as_unless_node() {
        walk_access(&un.predicate(), acc);
        if let Some(st) = un.statements() {
            for s in st.body().iter() {
                walk_access(&s, acc);
            }
        }
        if let Some(els) = un.else_clause() {
            if let Some(st) = els.statements() {
                for s in st.body().iter() {
                    walk_access(&s, acc);
                }
            }
        }
        return;
    }
    if let Some(els) = node.as_else_node() {
        if let Some(st) = els.statements() {
            for s in st.body().iter() {
                walk_access(&s, acc);
            }
        }
        return;
    }
    if let Some(and_n) = node.as_and_node() {
        walk_access(&and_n.left(), acc);
        walk_access(&and_n.right(), acc);
        return;
    }
    if let Some(or_n) = node.as_or_node() {
        walk_access(&or_n.left(), acc);
        walk_access(&or_n.right(), acc);
        return;
    }
    if let Some(lv) = node.as_local_variable_write_node() {
        walk_access(&lv.value(), acc);
        return;
    }
    if let Some(p) = node.as_parentheses_node() {
        if let Some(b) = p.body() {
            walk_access(&b, acc);
        }
        return;
    }
    if let Some(arr) = node.as_array_node() {
        for e in arr.elements().iter() {
            walk_access(&e, acc);
        }
        return;
    }
    if let Some(h) = node.as_hash_node() {
        for e in h.elements().iter() {
            walk_access(&e, acc);
        }
        return;
    }
    if let Some(kh) = node.as_keyword_hash_node() {
        for e in kh.elements().iter() {
            walk_access(&e, acc);
        }
        return;
    }
    if let Some(assoc) = node.as_assoc_node() {
        walk_access(&assoc.value(), acc);
        return;
    }
    if let Some(interp) = node.as_interpolated_string_node() {
        for part in interp.parts().iter() {
            if let Some(emb) = part.as_embedded_statements_node() {
                if let Some(st) = emb.statements() {
                    for s in st.body().iter() {
                        walk_access(&s, acc);
                    }
                }
            }
        }
        return;
    }
    if let Some(cn) = node.as_case_node() {
        if let Some(pred) = cn.predicate() { walk_access(&pred, acc); }
        for cond in cn.conditions().iter() { walk_access(&cond, acc); }
        if let Some(els) = cn.else_clause() {
            if let Some(st) = els.statements() {
                for s in st.body().iter() { walk_access(&s, acc); }
            }
        }
        return;
    }
    if let Some(wn) = node.as_when_node() {
        for c in wn.conditions().iter() { walk_access(&c, acc); }
        if let Some(st) = wn.statements() {
            for s in st.body().iter() { walk_access(&s, acc); }
        }
        return;
    }
    if let Some(wh) = node.as_while_node() {
        walk_access(&wh.predicate(), acc);
        if let Some(st) = wh.statements() {
            for s in st.body().iter() { walk_access(&s, acc); }
        }
        return;
    }
    if let Some(ut) = node.as_until_node() {
        walk_access(&ut.predicate(), acc);
        if let Some(st) = ut.statements() {
            for s in st.body().iter() { walk_access(&s, acc); }
        }
        return;
    }
    if let Some(ret) = node.as_return_node() {
        if let Some(args) = ret.arguments() {
            for a in args.arguments().iter() {
                walk_access(&a, acc);
            }
        }
    }
}
