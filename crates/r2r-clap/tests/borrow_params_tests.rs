use r2r_clap::ClapDomain;
use r2r_core::{CompilePolicy, DomainRegistry, InvariantSuite};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).unwrap();
    reg
}

fn compile_and_run_rustc_test(label: &str, src: &str) {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("r2r_clap_p1_{label}_{}_{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create tmp dir");
    let rs = tmp.join("check.rs");
    std::fs::write(&rs, src).expect("write check.rs");
    let bin = tmp.join("check_bin");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg(&rs)
        .output()
        .expect("run rustc");
    assert!(out.status.success(), "rustc -D warnings failed:\n{}\n--- src ---\n{src}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(&bin).output().expect("run test bin");
    assert!(run.status.success(), "test binary failed:\n{}", String::from_utf8_lossy(&run.stderr));
    let _ = std::fs::remove_dir_all(&tmp);
}

fn emit_main_rs(name: &str, spec: &str) -> String {
    let reg = clap_registry();
    let unit = reg
        .emit_unit(name, spec, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .unwrap_or_else(|e| panic!("emit {name} failed: {e}"));
    unit.files.get("src/main.rs").expect("src/main.rs").clone()
}

fn extract_body_slice(main_rs: &str, start_marker: &str, end_marker: &str) -> String {
    let start = main_rs.find(start_marker).unwrap_or_else(|| panic!("missing {start_marker} in:\n{main_rs}"));
    let stop = main_rs.find(end_marker).unwrap_or_else(|| panic!("missing {end_marker} in:\n{main_rs}"));
    main_rs[start..stop].to_string()
}

fn extract_fn(main_rs: &str, fn_sig: &str) -> String {
    let start = main_rs.find(fn_sig).unwrap_or_else(|| panic!("missing {fn_sig}"));
    let rest = &main_rs[start..];
    let mut depth = 0i32;
    let mut seen_open = false;
    for (idx, ch) in rest.char_indices() {
        if ch == '{' { depth += 1; seen_open = true; }
        else if ch == '}' { depth -= 1; if seen_open && depth == 0 { return rest[..=idx].to_string(); } }
    }
    panic!("unclosed fn {fn_sig}");
}

#[test]
fn borrow_only_params_across_helpers_modules_and_struct_methods() {
    let spec = r##"
cli "borrow_ok", version: "0.1.0" do
  enum :Tag do
    variant :Alpha
    variant :Beta, :i64
  end

  struct :Item do
    field :name, :string
    field :score, :i64
    #: (i64, String) -> i64
    def bonus(delta, tag_name)
      if tag_name == "vip" && self.name.start_with?("v")
        self.score + delta
      else
        self.score
      end
    end
  end

  module Ops
    extend self
    #: (String, [Item], Item, Hash[String, i64]) -> i64
    def inspect_all(key, items, focus, counts)
      total = focus.bonus(10, key)
      items.each do |it|
        total += it.score
      end
      case key
      when "vip"
        total += 5
      else
        total += 0
      end
      case key
      in "vip"
        total += 1
      in _
        total += 0
      end
      label = "#{key}:#{focus.name}"
      if label.empty? || !counts.key?(key)
        return total
      end
      total + counts.fetch(key, 0)
    end
  end

  helper :leaf_len, args: [:string], kw: { prefix: [:string, false] }, returns: :i64 do |s, prefix: "p"|
    s.start_with?(prefix) ? s.length : 0
  end

  helper :summarize, args: [:string, [:Item], :Item], returns: :i64 do |key, items, focus|
    counts = { "vip" => 4 }
    a = leaf_len(key, prefix: key)
    b = Ops.inspect_all(key, items, focus, counts)
    c = focus.name.length + counts.length + items.length
    a + b + c
  end

  helper :tally_raw_kw, args: [:string], returns: :i64 do |raw_key|
    type = raw_key.strip
    m = Hash.new(:i64)
    m[type] += 3
    m.fetch(type, 0)
  end

  args :A do
    arg :x, :string
  end

  command :go, args: :A do
    run do |x|
      it1 = Item.new(name: "vip1", score: 7)
      n = summarize(x, [it1], it1)
      r = tally_raw_kw(x)
      "#{n}:#{r}"
    end
  end
end
"##;
    let main_rs = emit_main_rs("borrow_ok.rbst", spec);

    let fn_leaf = extract_fn(&main_rs, "fn helper_leaf_len(");
    assert!(!fn_leaf.contains("to_string()"), "leaf_len should borrow s & prefix:\n{fn_leaf}");

    let fn_sum = extract_fn(&main_rs, "fn helper_summarize(");
    assert!(!fn_sum.contains("key.to_string()"), "summarize should borrow key:\n{fn_sum}");
    assert!(!fn_sum.contains("items.to_vec()"), "summarize should borrow items:\n{fn_sum}");
    assert!(!fn_sum.contains("focus.clone()"), "summarize should borrow focus:\n{fn_sum}");

    let fn_raw = extract_fn(&main_rs, "fn helper_tally_raw_kw(");
    assert!(!fn_raw.contains("raw_key.to_string()"), "tally_raw_kw should borrow raw_key:\n{fn_raw}");
    assert!(fn_raw.contains("let __k = &*r#type;"), "raw-ident r#type key should borrow cleanly:\n{fn_raw}");

    let mod_ops = extract_fn(&main_rs, "pub(crate) mod ops {");
    assert!(!mod_ops.contains("key.to_string()"), "Ops.inspect_all should borrow key:\n{mod_ops}");
    assert!(!mod_ops.contains("items.to_vec()"), "Ops.inspect_all should borrow items:\n{mod_ops}");
    assert!(!mod_ops.contains("focus.clone()"), "Ops.inspect_all should borrow focus:\n{mod_ops}");
    assert!(!mod_ops.contains("counts.clone()"), "Ops.inspect_all should borrow counts:\n{mod_ops}");

    let impl_item = extract_fn(&main_rs, "impl Item {");
    assert!(!impl_item.contains("tag_name.to_string()"), "Item#bonus should borrow tag_name:\n{impl_item}");

    let emitted = extract_body_slice(&main_rs, "#[derive(Debug, Clone, PartialEq, Eq)]\npub enum Tag", "#[derive(Args");
    let test_src = format!(
        "#![allow(clippy::needless_return, unused_parens)]\n{emitted}\n#[test]\nfn borrow_ok_runs() {{\n    let it = Item {{ name: \"vip1\".to_string(), score: 7 }};\n    let mut counts = std::collections::BTreeMap::new();\n    counts.insert(\"vip\".to_string(), 4);\n    assert_eq!(ops::inspect_all(\"vip\", &[it.clone()], &it, &counts), Ok(34));\n    assert_eq!(helper_summarize(\"vip\", &[it.clone()], &it), Ok(3 + 34 + 6));\n    assert_eq!(helper_tally_raw_kw(\"k\"), Ok(3));\n    assert_eq!(it.bonus(10, \"vip\"), Ok(17));\n}}\n"
    );
    compile_and_run_rustc_test("borrow_ok", &test_src);
}

#[test]
fn escape_safety_keeps_owned_rebinds_and_compiles() {
    let spec = r##"
cli "borrow_esc", version: "0.1.0" do
  enum :Tag do
    variant :One, :string
    variant :Two, :i64
  end

  struct :Boxed do
    field :label, :string
    field :n, :i64
    #: (String) -> i64
    def bump(extra)
      self.n += extra.length
      self.n
    end
  end

  helper :take_opt, args: [:"string?"], returns: :i64 do |s|
    s.present? ? 1 : 0
  end

  helper :ret_str, args: [:string], returns: :string do |s|
    return s if s.empty?
    s
  end

  module Esc
    extend self
    #: (String, Boxed, [String], Hash[String, String]) -> String
    def assign_and_store(s, bx, tags, m)
      y = s
      arr = [s]
      h = { "k" => s }
      b2 = Boxed.new(label: s, n: 1)
      opt_hit = take_opt(s)
      inc_hit = tags.include?(s) ? 1 : 0
      st_eq = bx == b2 ? 1 : 0
      "#{y}|#{arr.length}|#{h.fetch("k", "")}|#{opt_hit}|#{inc_hit}|#{st_eq}|#{m.fetch("x", "")}"
    end
    #: (String, [i64], Boxed, Hash[String, i64]) -> i64
    def mut_params(s, xs, bx, m)
      s = s + "!"
      s += "?"
      _ign = xs.pop
      bx.bump(s)
      m["k"] = 2
      s.length + xs.length + bx.n + m.fetch("k", 0)
    end
  end

  helper :match_enum, args: [:Tag], returns: :string do |t|
    case t
    in Tag::One(v)
      v
    in Tag::Two(n)
      "#{n}"
    end
  end

  args :A do
    arg :x, :string
  end

  command :go, args: :A do
    run do |x|
      b = Boxed.new(label: x, n: 2)
      a = ret_str(x)
      c = Esc.assign_and_store(x, b, [x], { "x" => x })
      d = Esc.mut_params(x, [1], b, { "a" => 1 })
      e = match_enum(Tag::One(x))
      "#{a}:#{c}:#{d}:#{e}"
    end
  end
end
"##;
    let main_rs = emit_main_rs("borrow_esc.rbst", spec);

    assert!(extract_fn(&main_rs, "fn helper_ret_str(").contains("let s = s.to_string();"));
    let mod_esc = extract_fn(&main_rs, "pub(crate) mod esc {");
    let fn_as = extract_fn(&mod_esc, "pub(crate) fn assign_and_store(");
    assert!(fn_as.contains("let s = s.to_string();"));
    assert!(fn_as.contains("let bx = bx.clone();"));
    assert!(fn_as.contains("let tags = tags.to_vec();"));
    let fn_mut = extract_fn(&mod_esc, "pub(crate) fn mut_params(");
    assert!(fn_mut.contains("let mut s = s.to_string();"));
    assert!(fn_mut.contains("let mut xs = xs.to_vec();"));
    assert!(fn_mut.contains("let mut bx = bx.clone();"));
    assert!(fn_mut.contains("let mut m = m.clone();"));
    assert!(extract_fn(&main_rs, "fn helper_match_enum(").contains("let t = t.clone();"));

    let emitted = extract_body_slice(&main_rs, "#[derive(Debug, Clone, PartialEq, Eq)]\npub enum Tag", "#[derive(Args");
    let test_src = format!(
        "#![allow(clippy::needless_return, unused_parens)]\n{emitted}\n#[test]\nfn borrow_esc_runs() {{\n    let bx = Boxed {{ label: \"hi\".to_string(), n: 2 }};\n    let mut m1 = std::collections::BTreeMap::new();\n    m1.insert(\"x\".to_string(), \"ok\".to_string());\n    let mut m2 = std::collections::BTreeMap::new();\n    m2.insert(\"a\".to_string(), 1);\n    assert_eq!(helper_ret_str(\"hi\"), \"hi\");\n    assert_eq!(esc::assign_and_store(\"hi\", &bx, &[\"hi\".to_string()], &m1), \"hi|1|hi|1|1|0|ok\");\n    assert_eq!(esc::mut_params(\"hi\", &[1], &bx, &m2), Ok(4 + 0 + 6 + 2));\n    assert_eq!(helper_match_enum(&Tag::One(\"z\".to_string())), \"z\");\n}}\n"
    );
    compile_and_run_rustc_test("borrow_esc", &test_src);
}

#[test]
fn soundness_edge_cases_parens_append_nested_field_shadowing_and_opt_coerce() {
    let spec = r##"
cli "borrow_edges", version: "0.1.0" do
  struct :Inner do
    field :values, [:string]
    field :name, :string
  end

  struct :Outer do
    field :inner, :Inner
    field :name, :string
  end

  helper :take_opt, args: [:"string?"], returns: :i64 do |s|
    s.present? ? 1 : 0
  end

  helper :parens_outer, args: [:Outer], returns: :string do |o|
    a = (o.name)
    a
  end

  helper :parens_recv, args: [:Outer], returns: :string do |o|
    b = (o).name
    b
  end

  helper :append_field, args: [:Outer, [:string]], returns: :i64 do |o, xs|
    ys = xs.append(o.name)
    ys.length
  end

  helper :nested_ro_named_field, args: [:Outer], returns: [:string] do |o|
    o.inner.values
  end

  helper :shadowed_other_param, args: [:string, :string, [:"string?"]], returns: :bool do |key, other, opts|
    !other.empty? && opts.any? { |other| other == key }
  end

  helper :opt_coerce_field, args: [:Outer], returns: :i64 do |o|
    take_opt(o.name)
  end

  args :A do
    arg :x, :string
  end

  command :go, args: :A do
    run do |x|
      o = Outer.new(inner: Inner.new(values: [x], name: x), name: x)
      a = parens_outer(o)
      b = parens_recv(o)
      n = append_field(o, [x])
      v = nested_ro_named_field(o)
      c = shadowed_other_param(x, "ok", [x, nil])
      d = opt_coerce_field(o)
      "#{a}|#{b}|#{n}|#{v.length}|#{c}|#{d}"
    end
  end
end
"##;
    let main_rs = emit_main_rs("borrow_edges.rbst", spec);
    assert!(extract_fn(&main_rs, "fn helper_parens_outer(").contains("let o = o.clone();"));
    assert!(extract_fn(&main_rs, "fn helper_parens_recv(").contains("let o = o.clone();"));
    assert!(extract_fn(&main_rs, "fn helper_append_field(").contains("let o = o.clone();"));
    assert!(extract_fn(&main_rs, "fn helper_nested_ro_named_field(").contains("let o = o.clone();"));
    assert!(extract_fn(&main_rs, "fn helper_shadowed_other_param(").contains("let key = key.to_string();"));
    assert!(!extract_fn(&main_rs, "fn helper_shadowed_other_param(").contains("let other = other.to_string();"));
    assert!(extract_fn(&main_rs, "fn helper_opt_coerce_field(").contains("let o = o.clone();"));

    let emitted = extract_body_slice(&main_rs, "#[derive(Clone, Debug, Default, PartialEq)]\npub struct Inner", "#[derive(Args");
    let test_src = format!(
        "#![allow(clippy::needless_return, unused_parens)]\n{emitted}\n#[test]\nfn borrow_edges_run() {{\n    let o = Outer {{ inner: Inner {{ values: vec![\"a\".to_string()], name: \"a\".to_string() }}, name: \"hi\".to_string() }};\n    assert_eq!(helper_parens_outer(&o), \"hi\");\n    assert_eq!(helper_parens_recv(&o), \"hi\");\n    assert_eq!(helper_append_field(&o, &[\"x\".to_string()]), 2);\n    assert_eq!(helper_nested_ro_named_field(&o), vec![\"a\".to_string()]);\n    assert!(helper_shadowed_other_param(\"hi\", \"other\", &[Some(\"hi\".to_string()), None]));\n    assert!(!helper_shadowed_other_param(\"no\", \"other\", &[Some(\"hi\".to_string()), None]));\n    assert_eq!(helper_opt_coerce_field(&o), 1);\n}}\n"
    );
    compile_and_run_rustc_test("borrow_edges", &test_src);
}
