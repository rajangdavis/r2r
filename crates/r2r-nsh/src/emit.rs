use crate::emit_laws::emit_laws;
use crate::emit_view::{emit_views, lower_reactive_value};
use crate::ir::{
    to_pascal_ident, to_snake_ident, ActionOp, LinuxGtkMode, NshIr, NshType, ThemeToken,
    NSH_CRATE_VERSION,
};
use r2r_core::emit_rust::RustWriter;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Composed-part module bundle emitted for embedding an NSH UI inside `r2r-compose`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NshPartFiles {
    pub mod_rs: String,
    pub extra_files: BTreeMap<String, String>,
    pub assets: BTreeMap<String, String>,
    pub deps: BTreeMap<String, String>,
    pub dev_deps: BTreeMap<String, String>,
    pub features: BTreeMap<String, Vec<String>>,
}

/// Emit module files, assets, Cargo dependencies, and feature flags for embedding as a composed part.
pub fn part_files(ir: &NshIr) -> NshPartFiles {
    let mut extra_files = BTreeMap::new();
    extra_files.insert("store.rs".to_string(), emit_store(ir));
    extra_files.insert("theme_tokens.rs".to_string(), emit_theme_tokens(ir));
    extra_files.insert("views.rs".to_string(), emit_views(ir));

    let mut assets = BTreeMap::new();
    assets.insert("nsh.json".to_string(), emit_nsh_json(ir));
    assets.insert("theme.json".to_string(), emit_theme_json(ir));

    NshPartFiles {
        mod_rs: emit_part_mod_rs(ir),
        extra_files,
        assets,
        deps: collect_deps(ir),
        dev_deps: collect_dev_deps(),
        features: collect_features(ir),
    }
}

fn core_dep_spec(ir: &NshIr) -> String {
    let mut core_feats = Vec::new();
    if ir.settings.net { core_feats.push("\"net\""); }
    if ir.settings.websocket { core_feats.push("\"websocket\""); }
    if core_feats.is_empty() {
        format!("{{ version = \"{NSH_CRATE_VERSION}\", default-features = false }}")
    } else {
        format!(
            "{{ version = \"{NSH_CRATE_VERSION}\", default-features = false, features = [{}] }}",
            core_feats.join(", ")
        )
    }
}

fn collect_deps(ir: &NshIr) -> BTreeMap<String, String> {
    let mut deps = BTreeMap::new();
    deps.insert("nsh-core".to_string(), core_dep_spec(ir));
    deps.insert(
        "nsh-base".to_string(),
        format!("{{ version = \"{NSH_CRATE_VERSION}\", default-features = false }}"),
    );
    if ir.settings.linux_gtk == LinuxGtkMode::OptIn {
        deps.insert(
            "nsh-platform-linux".to_string(),
            format!("{{ version = \"{NSH_CRATE_VERSION}\", default-features = false, optional = true }}"),
        );
    }
    deps.insert(
        "nsh-platform-macos".to_string(),
        format!("{{ version = \"{NSH_CRATE_VERSION}\", default-features = false, optional = true }}"),
    );
    deps.insert(
        "nsh-platform-windows".to_string(),
        format!("{{ version = \"{NSH_CRATE_VERSION}\", default-features = false, optional = true }}"),
    );
    deps
}

fn collect_dev_deps() -> BTreeMap<String, String> {
    let mut dev = BTreeMap::new();
    dev.insert(
        "nsh-testing".to_string(),
        format!("{{ version = \"{NSH_CRATE_VERSION}\", default-features = false }}"),
    );
    dev.insert(
        "nsh-engine".to_string(),
        format!("{{ version = \"{NSH_CRATE_VERSION}\", default-features = false }}"),
    );
    dev
}

fn collect_features(ir: &NshIr) -> BTreeMap<String, Vec<String>> {
    let mut feats = BTreeMap::new();
    if ir.settings.linux_gtk == LinuxGtkMode::OptIn {
        feats.insert("desktop-linux".to_string(), vec!["dep:nsh-platform-linux".to_string()]);
    }
    feats.insert("desktop-macos".to_string(), vec!["dep:nsh-platform-macos".to_string()]);
    feats.insert("desktop-windows".to_string(), vec!["dep:nsh-platform-windows".to_string()]);
    feats
}

fn emit_desktop_entry_fns(
    w: &mut RustWriter,
    ir: &NshIr,
    fn_sig: &str,
    root_path: &str,
    tokens_path: &str,
    return_exit_code: bool,
) {
    let has_linux = ir.settings.linux_gtk == LinuxGtkMode::OptIn;
    let any_feat = if has_linux {
        "any(feature = \"desktop-linux\", feature = \"desktop-macos\", feature = \"desktop-windows\")"
    } else {
        "any(feature = \"desktop-macos\", feature = \"desktop-windows\")"
    };
    let feat_hint = if has_linux {
        "desktop-linux|desktop-macos|desktop-windows"
    } else {
        "desktop-macos|desktop-windows"
    };
    w.line(format!("#[cfg({any_feat})]"));
    w.block(fn_sig, |w| {
        if has_linux {
            w.line("#[cfg(feature = \"desktop-linux\")] use nsh_platform_linux as platform;");
            w.line("#[cfg(all(not(feature = \"desktop-linux\"), feature = \"desktop-macos\"))] use nsh_platform_macos as platform;");
            w.line("#[cfg(all(not(feature = \"desktop-linux\"), not(feature = \"desktop-macos\"), feature = \"desktop-windows\"))] use nsh_platform_windows as platform;");
        } else {
            w.line("#[cfg(feature = \"desktop-macos\")] use nsh_platform_macos as platform;");
            w.line("#[cfg(all(not(feature = \"desktop-macos\"), feature = \"desktop-windows\"))] use nsh_platform_windows as platform;");
        }
        w.line(format!("let root = platform::Root::of::<{root_path}>().tokens({tokens_path}()).app_id({:?});", ir.app_id));
        w.line(format!("platform::run_app(platform::AppSource::Rust(root), platform::AppOptions {{ title: {:?}.to_string() }});", ir.title));
        if return_exit_code {
            w.line("std::process::ExitCode::SUCCESS");
        }
    });
    w.blank();
    w.line(format!("#[cfg(not({any_feat}))]"));
    w.block(fn_sig, |w| {
        w.line(format!(
            "println!(\"{{}} v{{}} (id={{}}) — build with --features {feat_hint} to launch native desktop UI\", {:?}, {:?}, {:?});",
            ir.title, ir.version, ir.app_id
        ));
        if return_exit_code {
            w.line("std::process::ExitCode::SUCCESS");
        }
    });
}

fn emit_part_mod_rs(ir: &NshIr) -> String {
    let root_pascal = ir.effective_root_view().map(|v| to_pascal_ident(&v.name)).unwrap_or_else(|| "App".to_string());
    let mut w = RustWriter::new();
    w.line("// Generated by r2r-nsh (composed part module root).");
    w.line("#![allow(dead_code, unused_imports)]");
    w.blank();
    w.line("pub mod store;");
    w.line("pub mod theme_tokens;");
    w.line("pub mod views;");
    w.blank();
    w.line("pub use store::*;");
    w.line(format!("pub use views::{{{root_pascal}, render_app}};"));
    w.blank();
    emit_desktop_entry_fns(
        &mut w,
        ir,
        "pub fn run() -> std::process::ExitCode",
        &format!("self::{root_pascal}"),
        "self::theme_tokens::css_vars",
        true,
    );
    w.into_string()
}

/// Emit the complete multi-file native Rust NSH (`v0.8.1`) crate.
pub fn files(ir: &NshIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("Cargo.toml".to_string(), emit_cargo_toml(ir));
    out.insert("nsh.json".to_string(), emit_nsh_json(ir));
    out.insert("theme.json".to_string(), emit_theme_json(ir));
    out.insert("src/theme_tokens.rs".to_string(), emit_theme_tokens(ir));
    out.insert("src/store.rs".to_string(), emit_store(ir));
    out.insert("src/views.rs".to_string(), emit_views(ir));
    out.insert("src/lib.rs".to_string(), emit_lib_rs(ir));
    out.insert("src/main.rs".to_string(), emit_main_rs(ir));
    out.insert("tests/laws.rs".to_string(), emit_laws(ir));
    out
}

fn emit_cargo_toml(ir: &NshIr) -> String {
    let crate_name = ir.crate_name();
    let mut core_feats = Vec::new();
    if ir.settings.net { core_feats.push("\"net\""); }
    if ir.settings.websocket { core_feats.push("\"websocket\""); }
    let core_line = if core_feats.is_empty() {
        format!("nsh-core = {{ version = \"{NSH_CRATE_VERSION}\", default-features = false }}")
    } else {
        format!("nsh-core = {{ version = \"{NSH_CRATE_VERSION}\", default-features = false, features = [{}] }}", core_feats.join(", "))
    };
    let mut s = String::new();
    s.push_str("[package]\n");
    s.push_str(&format!("name = {crate_name:?}\n"));
    s.push_str(&format!("version = {:?}\n", ir.version));
    s.push_str("edition = \"2021\"\n\n");
    s.push_str("[dependencies]\n");
    s.push_str(&format!("{core_line}\n"));
    s.push_str(&format!("nsh-base = {{ version = \"{NSH_CRATE_VERSION}\", default-features = false }}\n"));
    if ir.settings.linux_gtk == LinuxGtkMode::OptIn {
        s.push_str(&format!("nsh-platform-linux = {{ version = \"{NSH_CRATE_VERSION}\", default-features = false, optional = true }}\n"));
    }
    s.push_str(&format!("nsh-platform-macos = {{ version = \"{NSH_CRATE_VERSION}\", default-features = false, optional = true }}\n"));
    s.push_str(&format!("nsh-platform-windows = {{ version = \"{NSH_CRATE_VERSION}\", default-features = false, optional = true }}\n\n"));
    s.push_str("[dev-dependencies]\n");
    s.push_str(&format!("nsh-testing = {{ version = \"{NSH_CRATE_VERSION}\", default-features = false }}\n"));
    s.push_str(&format!("nsh-engine = {{ version = \"{NSH_CRATE_VERSION}\", default-features = false }}\n\n"));
    s.push_str("[features]\n");
    s.push_str("default = []\n");
    if ir.settings.linux_gtk == LinuxGtkMode::OptIn {
        s.push_str("desktop-linux = [\"dep:nsh-platform-linux\"]\n");
    }
    s.push_str("desktop-macos = [\"dep:nsh-platform-macos\"]\n");
    s.push_str("desktop-windows = [\"dep:nsh-platform-windows\"]\n");
    s
}

fn emit_nsh_json(ir: &NshIr) -> String {
    let root = ir.effective_root_view().map(|v| to_pascal_ident(&v.name)).unwrap_or_else(|| "App".to_string());
    let mut caps: Vec<&str> = Vec::new();
    if ir.settings.net { caps.push("net"); }
    if ir.settings.websocket { caps.push("websocket"); }
    let doc = json!({
        "name": ir.name,
        "title": ir.title,
        "id": ir.app_id,
        "version": ir.version,
        "appearance": ir.appearance.as_str(),
        "theme": "theme.json",
        "rust": ".",
        "root": root,
        "capabilities": caps,
    });
    format!("{}\n", serde_json::to_string_pretty(&doc).unwrap_or_default())
}

fn emit_theme_json(ir: &NshIr) -> String {
    let (mut colors, mut sizes, mut controls) = (Map::new(), Map::new(), Map::new());
    for tok in &ir.theme {
        match tok {
            ThemeToken::Color { name, value, .. } => { colors.insert(name.clone(), Value::String(value.clone())); }
            ThemeToken::Size { name, value, .. } => { sizes.insert(name.clone(), json!(value)); }
            ThemeToken::Control { name, style, track, thumb, .. } => {
                let mut obj = Map::new();
                if let Some(s) = style { obj.insert("style".to_string(), Value::String(s.clone())); }
                if let Some(t) = track { obj.insert("track".to_string(), Value::String(t.clone())); }
                if let Some(th) = thumb { obj.insert("thumb".to_string(), Value::String(th.clone())); }
                controls.insert(name.clone(), Value::Object(obj));
            }
        }
    }
    let doc = json!({ "color": colors, "size": sizes, "control": controls });
    format!("{}\n", serde_json::to_string_pretty(&doc).unwrap_or_default())
}

fn emit_theme_tokens(ir: &NshIr) -> String {
    let mut w = RustWriter::new();
    w.line("// Generated by r2r-nsh (theme design tokens).");
    w.block("pub mod color", |w| {
        for tok in &ir.theme {
            if let ThemeToken::Color { name, value, .. } = tok {
                w.line(format!("pub const {}: &str = {value:?};", to_snake_ident(name).to_ascii_uppercase()));
            }
        }
    });
    w.blank();
    w.block("pub mod size", |w| {
        for tok in &ir.theme {
            if let ThemeToken::Size { name, value, .. } = tok {
                w.line(format!("pub const {}: f64 = {value:?}_f64;", to_snake_ident(name).to_ascii_uppercase()));
            }
        }
    });
    w.blank();
    w.block("pub mod control", |w| {
        for tok in &ir.theme {
            if let ThemeToken::Control { name, style, track, thumb, .. } = tok {
                let u = to_snake_ident(name).to_ascii_uppercase();
                if let Some(s) = style { w.line(format!("pub const {u}: &str = {s:?};")); }
                if let Some(tr) = track { w.line(format!("pub const {u}_TRACK: &str = {tr:?};")); }
                if let Some(th) = thumb { w.line(format!("pub const {u}_THUMB: &str = {th:?};")); }
            }
        }
    });
    w.blank();
    w.block("pub fn css_vars() -> Vec<(&'static str, &'static str)>", |w| {
        let mut entries = Vec::new();
        for tok in &ir.theme {
            if let ThemeToken::Color { name, value, .. } = tok {
                entries.push(format!("({:?}, {value:?})", format!("--color-{}", to_snake_ident(name))));
            }
        }
        w.line(format!("vec![{}]", entries.join(", ")));
    });
    w.into_string()
}

fn emit_store(ir: &NshIr) -> String {
    let mut w = RustWriter::new();
    w.line("// Generated by r2r-nsh (single-owner reactive Store).");
    if !ir.states.is_empty() || !ir.derives.is_empty() || !ir.actions.is_empty() {
        w.line("use nsh_core::prelude::*;");
        w.blank();
    }
    for rec in &ir.records {
        let pascal = to_pascal_ident(&rec.name);
        w.line("#[derive(Debug, Clone, PartialEq, Default)]");
        w.block(format!("pub struct {pascal}"), |w| {
            for f in &rec.fields {
                w.line(format!("pub {}: {},", to_snake_ident(&f.name), f.ty.rust_type()));
            }
        });
        w.blank();
    }

    w.line("#[derive(Clone)]");
    w.block("pub struct Store", |w| {
        for st in &ir.states {
            w.line(format!("{}: Signal<{}>,", to_snake_ident(&st.name), st.ty.rust_type()));
        }
    });
    w.blank();
    w.block("impl Default for Store", |w| {
        w.line("fn default() -> Self { Self::new() }");
    });
    w.blank();
    w.block("impl Store", |w| {
        w.block("pub fn new() -> Self", |w| {
            w.block("Self", |w| {
                for st in &ir.states {
                    let init = st.default.as_ref().map(|d| d.rust_expr(&st.ty)).unwrap_or_else(|| st.ty.default_rust_expr());
                    w.line(format!("{}: Signal::new({init}),", to_snake_ident(&st.name)));
                }
            });
        });
        for st in &ir.states {
            let sn = to_snake_ident(&st.name);
            w.blank();
            w.block(format!("pub fn {sn}(&self) -> Signal<{}>", st.ty.rust_type()), |w| {
                w.line(format!("self.{sn}.clone()"));
            });
        }
        for d in &ir.derives {
            let dn = to_snake_ident(&d.name);
            let lowered = lower_reactive_value(&d.expr.raw, ir, None);
            w.blank();
            w.block(format!("pub fn {dn}(&self) -> Computed<{}>", d.ty.rust_type()), |w| {
                w.line("let store = self.clone();");
                w.line(format!("computed(move || {{ let _ = &store; {lowered} }})"));
            });
        }
        for act in &ir.actions {
            let an = to_snake_ident(&act.name);
            let params = act.params.iter().map(|p| format!("{}: {}", to_snake_ident(&p.name), p.ty.rust_type())).collect::<Vec<_>>().join(", ");
            let sig = if params.is_empty() { format!("pub fn {an}(&self)") } else { format!("pub fn {an}(&self, {params})") };
            w.blank();
            w.block(sig, |w| {
                if act.params.len() == 1 {
                    w.line(format!("let _ = &{};", to_snake_ident(&act.params[0].name)));
                } else if !act.params.is_empty() {
                    let refs = act.params.iter().map(|p| format!("&{}", to_snake_ident(&p.name))).collect::<Vec<_>>().join(", ");
                    w.line(format!("let _ = ({refs});"));
                }
                w.line("let store = self.clone();");
                w.block("untracked(move ||", |w| {
                    w.line("let _ = &store;");
                    for op in &act.ops { emit_action_op(w, ir, op); }
                });
                w.line(");");
            });
        }
    });
    w.into_string()
}

fn emit_action_op(w: &mut RustWriter, ir: &NshIr, op: &ActionOp) {
    match op {
        ActionOp::Inc { field, by, .. } => {
            let sn = to_snake_ident(field);
            let ty = ir.states.iter().find(|s| s.name == *field).map(|s| &s.ty);
            match ty {
                Some(NshType::U64) => w.line(format!("store.{sn}.update(|v| *v = v.saturating_add({}_u64));", (*by).max(0))),
                Some(NshType::F64) => w.line(format!("store.{sn}.update(|v| *v += {by}.0_f64);")),
                _ => w.line(format!("store.{sn}.update(|v| *v += {by}_i64);")),
            };
        }
        ActionOp::Dec { field, by, .. } => {
            let sn = to_snake_ident(field);
            let ty = ir.states.iter().find(|s| s.name == *field).map(|s| &s.ty);
            match ty {
                Some(NshType::U64) => w.line(format!("store.{sn}.update(|v| *v = v.saturating_sub({}_u64));", (*by).max(0))),
                Some(NshType::F64) => w.line(format!("store.{sn}.update(|v| *v -= {by}.0_f64);")),
                _ => w.line(format!("store.{sn}.update(|v| *v -= {by}_i64);")),
            };
        }
        ActionOp::Toggle { field, .. } => {
            w.line(format!("store.{}.update(|v| *v = !*v);", to_snake_ident(field)));
        }
        ActionOp::Clear { field, .. } => {
            let sn = to_snake_ident(field);
            let def = ir.states.iter().find(|s| s.name == *field).map(|s| s.ty.default_rust_expr()).unwrap_or_else(|| "String::new()".to_string());
            w.line(format!("store.{sn}.set({def});"));
        }
        ActionOp::Set { field, expr, .. } => {
            let sn = to_snake_ident(field);
            let val = lower_reactive_value(expr, ir, None);
            w.line(format!("store.{sn}.set({val});"));
        }
        ActionOp::ToggleField { list_field, key_param, target_field, .. } => {
            let lf = to_snake_ident(list_field);
            let kp = to_snake_ident(key_param);
            let tf = to_snake_ident(target_field);
            let key_field = ir.states.iter()
                .find(|s| s.name == *list_field)
                .and_then(|s| s.ty.element_record_name())
                .and_then(|rn| ir.records.iter().find(|r| r.name == rn))
                .and_then(|r| r.key.as_deref())
                .map(to_snake_ident)
                .unwrap_or_else(|| kp.clone());
            w.line(format!("store.{lf}.update(|items| {{ for item in items.iter_mut() {{ if item.{key_field} == {kp} {{ item.{tf} = !item.{tf}; }} }} }});"));
        }
        ActionOp::Push { field, fields, .. } => {
            let lf = to_snake_ident(field);
            if let Some(rec) = ir.states.iter()
                .find(|s| s.name == *field)
                .and_then(|s| s.ty.element_record_name())
                .and_then(|rn| ir.records.iter().find(|r| r.name == rn))
            {
                let rec_pascal = to_pascal_ident(&rec.name);
                let inits: Vec<String> = rec.fields.iter().map(|f| {
                    let fs = to_snake_ident(&f.name);
                    let val = if let Some(raw) = fields.get(&f.name) {
                        let lowered = lower_reactive_value(raw, ir, None);
                        if matches!(f.ty, NshType::String) && !raw.contains('@') {
                            format!("String::from({raw:?})")
                        } else {
                            lowered
                        }
                    } else {
                        f.ty.default_rust_expr()
                    };
                    format!("{fs}: {val}")
                }).collect();
                w.line(format!("store.{lf}.update(|items| items.push({rec_pascal} {{ {} }}));", inits.join(", ")));
            }
        }
    }
}

fn emit_lib_rs(ir: &NshIr) -> String {
    let root_pascal = ir.effective_root_view().map(|v| to_pascal_ident(&v.name)).unwrap_or_else(|| "App".to_string());
    let mut w = RustWriter::new();
    w.inner_attr("forbid(unsafe_code)");
    w.blank();
    w.line("pub mod store;");
    w.line("pub mod theme_tokens;");
    w.line("pub mod views;");
    w.blank();
    w.line("pub use store::*;");
    w.line(format!("pub use views::{{{root_pascal}, render_app}};"));
    w.blank();
    w.line(format!("nsh_core::native_module!({:?}, {root_pascal});", ir.name));
    w.into_string()
}

fn emit_main_rs(ir: &NshIr) -> String {
    let crate_name = ir.crate_name();
    let root_pascal = ir.effective_root_view().map(|v| to_pascal_ident(&v.name)).unwrap_or_else(|| "App".to_string());
    let mut w = RustWriter::new();
    w.inner_attr("forbid(unsafe_code)");
    w.blank();
    emit_desktop_entry_fns(
        &mut w,
        ir,
        "fn main()",
        &format!("{crate_name}::{root_pascal}"),
        &format!("{crate_name}::theme_tokens::css_vars"),
        false,
    );
    w.into_string()
}
