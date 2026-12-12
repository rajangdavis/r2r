//! Embedded LSP stdio client for generated `r2r-gpui` applications: an app declaring a connected language server
//! includes this module. A server is known by its place among the app's. It is started by the first
//! `opened(server, command, path, text, ..)`, on the thread that calls; a thread of its own reads what it sends. Every
//! file's diagnostics are kept as the server last published them, and the app is handed those of the file in front
//! only (`take`): the file a server was last told of. Only what diagnostics and hover need is spoken: `initialize`, the text
//! of a file (whole, each time), `textDocument/publishDiagnostics`, and `textDocument/hover`, whose answer is left
//! for the store likewise (`take_hovers`). For an app that colors its text (`tokens into:`), each telling of a file's
//! text also asks for its tokens (`textDocument/semanticTokens/full`), left for the store as `take_tokens` hands
//! them. For an app that asks what may stand at a place (`completion into:`), `textDocument/completion` is spoken
//! too, and its answer left for the store as `take_completions` hands it. `definition` asks where a name is declared
//! (`textDocument/definition`) and `symbols` what the app of a file declares (`textDocument/documentSymbol`); these two
//! wait for their answer, three seconds at most. A server that cannot be started, or that goes away, is said once on stderr
//! and gets nothing more.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex};

/// One diagnostic a language server published. Lines and columns count from 1 (a column in UTF-16 units, as the
/// server counts); `severity` is error, warning, info or hint.
#[derive(Clone, Debug, PartialEq)]
pub struct Diagnostic {
    pub line: i64,
    pub col: i64,
    pub end_line: i64,
    pub end_col: i64,
    pub severity: String,
    pub message: String,
    pub source: String,
    pub code: String,
}

/// The diagnostics of the file a server's app has in front: all the file has now.
#[derive(Debug, PartialEq)]
pub struct Published {
    pub server: usize,
    pub path: String,
    pub items: Vec<Diagnostic>,
}

/// Every file's diagnostics as its server last published them (each publication is all the file has, so the newest
/// replaces the one before whole), and the file each server's app has in front.
#[derive(Default)]
struct Kept {
    by_path: HashMap<(usize, String), Vec<Diagnostic>>,
    front: HashMap<usize, String>,
    /// The servers whose front file's diagnostics the app has not been handed since they last changed.
    due: Vec<usize>,
}

impl Kept {
    /// The app of `server` has the file `path` in front now, or no file when `path` is empty.
    fn front(&mut self, server: usize, path: &str) {
        if path.is_empty() {
            if self.front.remove(&server).is_some() {
                self.owe(server);
            }
            return;
        }
        if self.front.get(&server).map(String::as_str) != Some(path) {
            self.front.insert(server, path.to_string());
            self.owe(server);
        }
    }

    /// `server` published `items` for the file `path`.
    fn published(&mut self, server: usize, path: String, items: Vec<Diagnostic>) {
        let in_front = self.front.get(&server) == Some(&path);
        self.by_path.insert((server, path), items);
        if in_front {
            self.owe(server);
        }
    }

    /// The app of `server` closed the file `path`: drop its kept diagnostics, and re-hand the front file's
    /// (now empty) diagnostics if `path` was in front.
    fn closed(&mut self, server: usize, path: &str) {
        self.by_path.remove(&(server, path.to_string()));
        if self.front.get(&server).map(String::as_str) == Some(path) {
            self.owe(server);
        }
    }

    fn owe(&mut self, server: usize) {
        if !self.due.contains(&server) {
            self.due.push(server);
        }
    }

    /// The front file's diagnostics of each server that has new ones for it, or a new file in front.
    fn take(&mut self) -> Vec<Published> {
        let mut out = Vec::new();
        for server in std::mem::take(&mut self.due) {
            match self.front.get(&server).cloned() {
                Some(path) => {
                    let items = self.by_path.get(&(server, path.clone())).cloned().unwrap_or_default();
                    out.push(Published { server, path, items });
                }
                None => {
                    out.push(Published { server, path: String::new(), items: Vec::new() });
                }
            }
        }
        out
    }
}

/// A server's answer to the last `hover` asked of it, as lines of text; none when it knows nothing of the place.
pub struct Hovered {
    pub server: usize,
    pub lines: Vec<String>,
}

/// A server's answer to the last asking for a file's tokens: each line that has any (counted from 1), with its
/// tokens as numbers with a space between: a first character (from 0), how many characters, and a kind (its place in
/// `KINDS`), for each. None when the file has no tokens.
pub struct Tokened {
    pub server: usize,
    pub lines: Vec<(i64, String)>,
}

/// What a server offered at the place of the last `complete` asked of it: the text of each (its `label`) and a line
/// about it (its `detail`, "" without one); none when it offers nothing there.
pub struct Completed {
    pub server: usize,
    pub items: Vec<(String, String)>,
}

/// The kinds of token kept, by their LSP names; a token of another type is dropped. `r2r-gpui`'s `TOKEN_KINDS` matches
/// this list, and `token_colors:` on a `text` names a color for each.
const KINDS: [&str; 9] = ["comment", "string", "number", "keyword", "type", "variable", "property", "symbol", "function"];

/// Maps an LSP semantic token type (both exact `KINDS` names and common aliases from external servers such as
/// `rust-analyzer` and `ruby-lsp`) to its index in `KINDS`.
fn kind_of(token_type: &str) -> Option<usize> {
    match token_type {
        "comment" => Some(0),
        "string" | "escapeSequence" | "formatSpecifier" | "regexp" => Some(1),
        "number" => Some(2),
        "keyword" | "boolean" | "modifier" | "operator" => Some(3),
        "type" | "class" | "struct" | "enum" | "interface" | "typeParameter" | "builtinType" | "namespace"
        | "selfTypeKeyword" | "union" | "typeAlias" => Some(4),
        "variable" | "parameter" | "selfKeyword" | "lifetime" | "const" | "static" | "constParameter" => Some(5),
        "property" | "field" => Some(6),
        "symbol" | "enumMember" | "decorator" | "attribute" | "label" | "derive" | "deriveHelper" => Some(7),
        "function" | "method" | "macro" | "procMacro" => Some(8),
        _ => None,
    }
}

/// The LSP `languageId` for `path`, inferred from its basename or extension.
fn language_id(path: &str) -> &'static str {
    let p = std::path::Path::new(path);
    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
        if matches!(name, "Rakefile" | "Gemfile" | "Guardfile") {
            return "ruby";
        }
    }
    match p.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
        Some("rbst" | "rb" | "rake" | "gemspec") => "ruby",
        Some("rs") => "rust",
        Some("md" | "markdown") => "markdown",
        _ => "plaintext",
    }
}

struct Client {
    /// The server's input; `None` when it could not be started or stopped reading.
    stdin: Option<ChildStdin>,
    /// Whether the server has answered `initialize`. Until then what is to be sent waits in `waiting`.
    ready: bool,
    waiting: Vec<Value>,
    /// The version last sent of each file the server was told of, by URI.
    versions: HashMap<String, i64>,
    /// The id of the last request sent (`initialize` is 1), and that of the last `hover`: an answer to an earlier
    /// hover is dropped.
    last_id: i64,
    hover_id: i64,
    /// The id of the last `complete`: an answer to an earlier one is dropped.
    complete_id: i64,
    /// The id of the last asking for tokens, and the text the server had been told then: an answer counts in
    /// UTF-16 units, and the text says which characters those are.
    tokens_id: i64,
    tokens_text: String,
    /// The file (its URI) the last asking for tokens was about, and for each file the tokens last answered with the
    /// text they are of: a file told again with that text has them back at once, and the server is not asked.
    tokens_uri: String,
    tokens_kept: HashMap<String, (String, Vec<(i64, String)>)>,
    /// For each token type of the server's legend, its place in `KINDS`, when it has one.
    legend: Vec<Option<usize>>,
    /// The configuration last sent to this server instance via `workspace/didChangeConfiguration`.
    config: Option<Value>,
    /// The `rootUri` this instance was started with: a `configure` naming another root starts it again.
    root: Option<String>,
}

impl Default for Client {
    fn default() -> Self {
        Client {
            stdin: None,
            ready: false,
            waiting: Vec::new(),
            versions: HashMap::new(),
            last_id: 1,
            hover_id: 0,
            complete_id: 0,
            tokens_id: 0,
            tokens_text: String::new(),
            tokens_uri: String::new(),
            tokens_kept: HashMap::new(),
            legend: Vec::new(),
            config: None,
            root: None,
        }
    }
}

static CLIENTS: Mutex<Vec<Option<Arc<Mutex<Client>>>>> = Mutex::new(Vec::new());
static KEPT: LazyLock<Mutex<Kept>> = LazyLock::new(|| Mutex::new(Kept::default()));
static HOVERS: Mutex<Vec<Hovered>> = Mutex::new(Vec::new());
static TOKENS: Mutex<Vec<Tokened>> = Mutex::new(Vec::new());
static COMPLETIONS: Mutex<Vec<Completed>> = Mutex::new(Vec::new());
/// Per-server configuration kept across restarts so `start()` re-sends `workspace/didChangeConfiguration`
/// right after `initialized`.
static CONFIGS: LazyLock<Mutex<HashMap<usize, Value>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// The workspace root (`@root`) the editor last configured each server with, as the path it is: `start` gives it to
/// the server as `rootUri`, so that the server serves the workspace in front and not where the editor was started.
static ROOTS: LazyLock<Mutex<HashMap<usize, String>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
type AskedWaiter = (usize, i64, String, fn(&Value, &str) -> String, std::sync::mpsc::Sender<String>);
/// Each `definition` or `symbols` that waits for its answer: its server, the id of its request, the path asked about,
/// what reads the answer, and where it goes.
static DEFINITIONS: Mutex<Vec<AskedWaiter>> = Mutex::new(Vec::new());

/// For each server whose file in front has other diagnostics than at the last call (the server published for it, or
/// another file came in front), all that file has now.
pub fn take() -> Vec<Published> {
    KEPT.lock().unwrap().take()
}

/// Every file server `server` has published diagnostics for that currently has at least one error or warning,
/// sorted by path, one row per file: `errors\twarnings\tpath` (the path is absolute).
pub fn problem_files(server: usize) -> String {
    let mut rows: Vec<(String, usize, usize)> = KEPT
        .lock()
        .unwrap()
        .by_path
        .iter()
        .filter(|((s, _), _)| *s == server)
        .filter_map(|((_, path), items)| {
            let errors = items.iter().filter(|d| d.severity == "error").count();
            let warnings = items.iter().filter(|d| d.severity == "warning").count();
            if errors > 0 || warnings > 0 { Some((path.clone(), errors, warnings)) } else { None }
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.into_iter().map(|(p, e, w)| format!("{e}\t{w}\t{p}")).collect::<Vec<_>>().join("\n")
}

/// Tells server `server` (started with `command` if this is its first call) the text the file `path` has now, which
/// makes it the file in front. `path` is absolute. With `tokens`, the file's tokens are asked for too; the answer
/// comes with `take_tokens`.
pub fn opened(server: usize, command: &[&str], path: &str, text: &str, tokens: bool) {
    KEPT.lock().unwrap().front(server, path);
    let client = client(server, command);
    let mut c = client.lock().unwrap();
    if c.stdin.is_none() {
        return;
    }
    let uri = uri_of(path);
    let version = {
        let v = c.versions.entry(uri.clone()).or_insert(0);
        *v += 1;
        *v
    };
    let message = if version == 1 {
        let doc = json!({ "uri": uri, "languageId": language_id(path), "version": version, "text": text });
        json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": doc } })
    } else {
        let params = json!({ "textDocument": { "uri": uri, "version": version }, "contentChanges": [{ "text": text }] });
        json!({ "jsonrpc": "2.0", "method": "textDocument/didChange", "params": params })
    };
    c.post(message);
    if tokens {
        TOKENS.lock().unwrap().retain(|t| t.server != server);
        let kept = c.tokens_kept.get(&uri).filter(|(of, _)| of == text).map(|(_, lines)| lines.clone());
        if let Some(lines) = kept {
            // No answer has the id 0: one still on its way, for another file or an older text, is dropped.
            c.tokens_id = 0;
            TOKENS.lock().unwrap().push(Tokened { server, lines });
            return;
        }
        c.last_id += 1;
        c.tokens_id = c.last_id;
        c.tokens_text = text.to_string();
        c.tokens_uri = uri.clone();
        let params = json!({ "textDocument": { "uri": uri } });
        let ask = json!({ "jsonrpc": "2.0", "id": c.tokens_id, "method": "textDocument/semanticTokens/full", "params": params });
        c.post(ask);
    }
}

/// Starts server `server` with `command` when it is not running: an app that wants its server ready before the first
/// file is told (`opened` starts it too).
pub fn wake(server: usize, command: &[&str]) {
    client(server, command);
}

/// Ends server `server`: its input is closed, which a server takes as its end, and it is forgotten, so the next `wake`
/// or `opened` starts another, which is told every file afresh.
pub fn stop(server: usize) {
    let gone = CLIENTS.lock().unwrap().get_mut(server).and_then(Option::take);
    if let Some(client) = gone {
        client.lock().unwrap().stdin = None;
    }
    KEPT.lock().unwrap().by_path.retain(|(s, _), _| *s != server);
}

/// Tells server `server` (without starting one if none is running) that `path` was saved on disk, if the server has
/// been told of that file (`opened`).
pub fn saved(server: usize, command: &[&str], path: &str) {
    let _ = command;
    let Some(client) = CLIENTS.lock().unwrap().get(server).and_then(Option::clone) else {
        return;
    };
    let mut c = client.lock().unwrap();
    let uri = uri_of(path);
    if c.stdin.is_none() || !c.versions.contains_key(&uri) {
        return;
    }
    let message = json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didSave",
        "params": { "textDocument": { "uri": uri } }
    });
    c.post(message);
}

/// Tells server `server` (without starting one if none is running) that `path` was closed, dropping its version,
/// cached tokens, and kept diagnostics.
pub fn closed(server: usize, path: &str) {
    let existing = CLIENTS.lock().unwrap().get(server).and_then(Option::clone);
    if let Some(client) = existing {
        let mut c = client.lock().unwrap();
        let uri = uri_of(path);
        if c.tokens_uri == uri {
            c.tokens_id = 0;
            TOKENS.lock().unwrap().retain(|t| t.server != server);
        }
        if c.versions.remove(&uri).is_some() {
            c.tokens_kept.remove(&uri);
            if c.stdin.is_some() {
                let message = json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/didClose",
                    "params": { "textDocument": { "uri": uri } }
                });
                c.post(message);
            }
        }
    }
    KEPT.lock().unwrap().closed(server, path);
}

/// Tells the client (without starting a server if none is running) that `path` is now the file in front for `server`,
/// or that no file is in front when `path` is empty. Updates the front file for diagnostics, drains any queued
/// semantic tokens for `server`, and cancels an in-flight semantic-tokens request for a different file.
pub fn focus(server: usize, path: &str) {
    let existing = CLIENTS.lock().unwrap().get(server).and_then(Option::clone);
    if let Some(client) = existing {
        let mut c = client.lock().unwrap();
        if path.is_empty() || c.tokens_uri != uri_of(path) {
            c.tokens_id = 0;
        }
        // Strict lock order: client -> leaf (KEPT, then TOKENS; never nested).
        KEPT.lock().unwrap().front(server, path);
        TOKENS.lock().unwrap().retain(|t| t.server != server);
    } else {
        KEPT.lock().unwrap().front(server, path);
        TOKENS.lock().unwrap().retain(|t| t.server != server);
    }
}

/// Sends `workspace/didChangeConfiguration` with `settings_json` to server `server` (starting it if not running) and
/// remembers the settings so restarts send them right after `initialized`. Invalid JSON is ignored silently.
///
/// A `root` among the settings is the workspace the editor is in (`@root`), not a setting: it is where the server is
/// started (`rootUri`), and one already speaking for another root is started again so that it says this one.
pub fn configure(server: usize, command: &[&str], settings_json: &str) {
    let Ok(mut val) = serde_json::from_str::<Value>(settings_json) else {
        return;
    };
    if let Some(root) = val.get("root").and_then(Value::as_str).map(|root| root.trim().to_string()) {
        if let Value::Object(settings) = &mut val {
            settings.remove("root");
        }
        ROOTS.lock().unwrap().insert(server, root);
    }
    CONFIGS.lock().unwrap().insert(server, val.clone());
    let started = CLIENTS.lock().unwrap().get(server).and_then(Option::clone);
    let moved = started.is_some_and(|client| {
        let c = client.lock().unwrap();
        c.stdin.is_some() && c.root != root_uri(server)
    });
    if moved {
        stop(server);
    }
    let client = client(server, command);
    let mut c = client.lock().unwrap();
    if c.stdin.is_none() {
        return;
    }
    if c.ready && c.config.as_ref() != Some(&val) {
        c.config = Some(val.clone());
        c.send(&json!({
            "jsonrpc": "2.0",
            "method": "workspace/didChangeConfiguration",
            "params": { "settings": val }
        }));
    }
}

/// The answers to the askings for tokens that came since the last call.
pub fn take_tokens() -> Vec<Tokened> {
    std::mem::take(&mut *TOKENS.lock().unwrap())
}

/// The answers to `hover` that came since the last call.
pub fn take_hovers() -> Vec<Hovered> {
    std::mem::take(&mut *HOVERS.lock().unwrap())
}

/// Asks server `server` what it knows of line `line`, column `col` (both from 1, the column in UTF-16 units) of the
/// file `path`, which it must have been told of (`opened`); the answer comes with `take_hovers`.
pub fn hover(server: usize, command: &[&str], path: &str, line: i64, col: i64) {
    let client = client(server, command);
    let mut c = client.lock().unwrap();
    let uri = uri_of(path);
    if c.stdin.is_none() || !c.versions.contains_key(&uri) {
        return;
    }
    c.last_id += 1;
    c.hover_id = c.last_id;
    let params = json!({ "textDocument": { "uri": uri }, "position": { "line": line - 1, "character": col - 1 } });
    let message = json!({ "jsonrpc": "2.0", "id": c.hover_id, "method": "textDocument/hover", "params": params });
    c.post(message);
}

/// The answers to `complete` that came since the last call.
pub fn take_completions() -> Vec<Completed> {
    std::mem::take(&mut *COMPLETIONS.lock().unwrap())
}

/// Asks server `server` what may stand at line `line`, column `col` (both from 1, the column in UTF-16 units) of the
/// file `path`, which it must have been told of (`opened`); the answer comes with `take_completions`.
pub fn complete(server: usize, command: &[&str], path: &str, line: i64, col: i64) {
    let client = client(server, command);
    let mut c = client.lock().unwrap();
    let uri = uri_of(path);
    if c.stdin.is_none() || !c.versions.contains_key(&uri) {
        return;
    }
    c.last_id += 1;
    c.complete_id = c.last_id;
    let params = json!({ "textDocument": { "uri": uri }, "position": { "line": line - 1, "character": col - 1 } });
    let message = json!({ "jsonrpc": "2.0", "id": c.complete_id, "method": "textDocument/completion", "params": params });
    c.post(message);
}

/// Asks server `server` where the name at line `line`, column `col` (both from 1, the column in UTF-16 units) of the
/// file `path` is declared, and waits for the answer, three seconds at most: "line\tcol\tpath" (counted likewise, the
/// path absolute), or "" when the server knows no such place, was not told of the file, or did not answer in time.
pub fn definition(server: usize, command: &[&str], path: &str, line: i64, col: i64) -> String {
    asked(server, command, path, "textDocument/definition", json!({ "line": line - 1, "character": col - 1 }), |v, _| definition_place(v))
}

/// Asks server `server` what the app the file `path` is part of declares, and waits for the answer, three seconds at
/// most: a row for each symbol, "id\tlabel\tparent\tkind\tline\tcol\tpath". `label` is its name, `parent` the id of
/// the one it is in ("" at the top), `id` the parent's, a `/`, and the name; `kind` is LSP's number (3 for a
/// namespace); line and column count from 1 and the path is absolute. `path` may be a folder: `r2r lsp` answers
/// with the composition in it. "" when the server knows none or did not answer in time.
pub fn symbols(server: usize, command: &[&str], path: &str) -> String {
    asked(server, command, path, "textDocument/documentSymbol", Value::Null, symbol_rows)
}

/// One request about the file `path` (at `position`, unless that is null), waited for three seconds at most: what
/// `read` makes of the answer, or "".
fn asked(server: usize, command: &[&str], path: &str, method: &str, position: Value, read: fn(&Value, &str) -> String) -> String {
    let (answer, waiting) = std::sync::mpsc::channel();
    {
        // The client is let go before the wait: the thread that reads the answer takes it.
        let client = client(server, command);
        let mut c = client.lock().unwrap();
        let uri = uri_of(path);
        // A place is in a text the server was told; the symbols may be asked of a path it was not told (a folder).
        if c.stdin.is_none() || (!position.is_null() && !c.versions.contains_key(&uri)) {
            return String::new();
        }
        c.last_id += 1;
        let id = c.last_id;
        DEFINITIONS.lock().unwrap().push((server, id, path.to_string(), read, answer));
        let mut params = json!({ "textDocument": { "uri": uri } });
        if !position.is_null() {
            params["position"] = position;
        }
        let message = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        c.post(message);
    }
    waiting.recv_timeout(std::time::Duration::from_secs(3)).unwrap_or_default()
}

fn client(server: usize, command: &[&str]) -> Arc<Mutex<Client>> {
    let mut all = CLIENTS.lock().unwrap();
    if all.len() <= server {
        all.resize(server + 1, None);
    }
    if let Some(c) = &all[server] {
        return c.clone();
    }
    let c = Arc::new(Mutex::new(Client::default()));
    all[server] = Some(c.clone());
    start(server, command, &c);
    c
}

/// The `rootUri` a server is given: the workspace root the editor configured (`@root`, in `configure`), else
/// `RAJ_ROOT`, else the directory the editor was started in; none when it has none of them.
fn workspace_root(configured: Option<&str>, env: Option<&str>, cwd: Option<&str>) -> Option<String> {
    let given = |root: Option<&str>| root.map(str::trim).filter(|root| !root.is_empty()).map(uri_of);
    given(configured).or_else(|| given(env)).or_else(|| given(cwd))
}

/// The `rootUri` server `server` is to be started with (`workspace_root`, of what it was configured with).
fn root_uri(server: usize) -> Option<String> {
    let configured = ROOTS.lock().unwrap().get(&server).cloned();
    let env = std::env::var("RAJ_ROOT").ok();
    let cwd = std::env::current_dir().ok().map(|dir| dir.to_string_lossy().into_owned());
    workspace_root(configured.as_deref(), env.as_deref(), cwd.as_deref())
}

/// Whether `path` is a file that can be run.
fn executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// The command to run for `command`: when it names `r2r`, the one `R2R_BIN` names if it can be run, else the `r2r`
/// that stands beside this program (the editor and the language server are built together, into one directory), else
/// `r2r` as `PATH` has it. Every other command is run as it is.
fn resolve_r2r_command(command: &[&str], bin: Option<&str>, exe: Option<&Path>) -> Vec<String> {
    let mut argv: Vec<String> = command.iter().map(|part| (*part).to_string()).collect();
    if argv.first().map(String::as_str) != Some("r2r") {
        return argv;
    }
    let named = bin.map(str::trim).filter(|bin| !bin.is_empty()).map(PathBuf::from).filter(|bin| executable(bin));
    let beside = exe
        .and_then(Path::parent)
        .map(|dir| dir.join(if cfg!(windows) { "r2r.exe" } else { "r2r" }))
        .filter(|bin| executable(bin));
    if let Some(found) = named.or(beside) {
        argv[0] = found.to_string_lossy().into_owned();
    }
    argv
}

/// `command` with its first word resolved (`resolve_r2r_command`), against this program's place and `R2R_BIN`.
fn command_line(command: &[&str]) -> Vec<String> {
    let bin = std::env::var("R2R_BIN").ok();
    let exe = std::env::current_exe().ok();
    resolve_r2r_command(command, bin.as_deref(), exe.as_deref())
}

fn start(server: usize, command: &[&str], client: &Arc<Mutex<Client>>) {
    if command.is_empty() {
        return;
    }
    let argv = command_line(command);
    let spawned = Command::new(&argv[0]).args(&argv[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            eprintln!("language server `{}`: cannot start it: {e}", argv.join(" "));
            return;
        }
    };
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return;
    };
    let root = root_uri(server);
    let mut c = client.lock().unwrap();
    c.stdin = Some(stdin);
    c.root = root.clone();
    let capabilities = json!({
        "textDocument": {
            "synchronization": { "didSave": true },
            "publishDiagnostics": {},
            "hover": { "contentFormat": ["plaintext", "markdown"] },
            "completion": { "completionItem": { "snippetSupport": false } },
            "definition": {},
            "documentSymbol": { "hierarchicalDocumentSymbolSupport": true },
            "semanticTokens": {
                "requests": { "full": true },
                "tokenTypes": KINDS,
                "tokenModifiers": [],
                "formats": ["relative"]
            }
        }
    });
    let params = json!({ "processId": std::process::id(), "rootUri": root, "capabilities": capabilities });
    c.send(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params }));
    let client = client.clone();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        while let Some(message) = read_message(&mut reader) {
            received(server, &client, &message);
        }
        let _ = child.wait();
    });
}

impl Client {
    /// Sends a message, or keeps it until the server has answered `initialize`.
    fn post(&mut self, message: Value) {
        if self.ready {
            self.send(&message);
        } else {
            self.waiting.push(message);
        }
    }

    fn send(&mut self, message: &Value) {
        let Some(stdin) = self.stdin.as_mut() else {
            return;
        };
        let body = message.to_string();
        let sent = write!(stdin, "Content-Length: {}\r\n\r\n{body}", body.len()).and_then(|_| stdin.flush());
        if let Err(e) = sent {
            eprintln!("language server: it takes no more: {e}");
            self.stdin = None;
        }
    }
}

/// One message: its headers (only `Content-Length` matters), a blank line, that many bytes of JSON. `None` at the end
/// of the server's output, or at a message that cannot be read.
fn read_message(reader: &mut impl BufRead) -> Option<Value> {
    let mut length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some(n) = line.strip_prefix("Content-Length:") {
            length = n.trim().parse().ok()?;
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

fn received(server: usize, client: &Arc<Mutex<Client>>, message: &Value) {
    let method = message["method"].as_str();
    if method.is_none() && message["id"] == 1 {
        // The answer to `initialize`: the server may now be told of files.
        let mut c = client.lock().unwrap();
        let types = message["result"]["capabilities"]["semanticTokensProvider"]["legend"]["tokenTypes"].as_array();
        c.legend = types.into_iter().flatten().map(|t| t.as_str().and_then(kind_of)).collect();
        c.send(&json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }));
        if let Some(val) = CONFIGS.lock().unwrap().get(&server).cloned() {
            c.config = Some(val.clone());
            c.send(&json!({
                "jsonrpc": "2.0",
                "method": "workspace/didChangeConfiguration",
                "params": { "settings": val }
            }));
        }
        c.ready = true;
        for waiting in std::mem::take(&mut c.waiting) {
            c.send(&waiting);
        }
    } else if method == Some("textDocument/publishDiagnostics") {
        let params = &message["params"];
        let Some(path) = params["uri"].as_str().and_then(path_of) else {
            return;
        };
        let items = params["diagnostics"].as_array().map(|all| all.iter().map(diagnostic).collect()).unwrap_or_default();
        KEPT.lock().unwrap().published(server, path, items);
    } else if method.is_none() {
        // An answer to a request: only the ones to the last `hover`, the last `complete` and the last asking for
        // tokens are still wanted.
        let id = message["id"].as_i64();
        let asked = {
            let mut all = DEFINITIONS.lock().unwrap();
            all.iter().position(|(s, i, _, _, _)| *s == server && Some(*i) == id).map(|at| all.remove(at))
        };
        if let Some((_, _, path, read, answer)) = asked {
            // A `definition` that gave up waiting is gone, and its answer with it.
            let _ = answer.send(read(&message["result"], &path));
            return;
        }
        let mut c = client.lock().unwrap();
        if id == Some(c.hover_id) {
            let lines = hover_text(&message["result"]["contents"]).lines().map(String::from).collect();
            HOVERS.lock().unwrap().push(Hovered { server, lines });
        } else if id == Some(c.complete_id) {
            let items = completion_items(&message["result"]);
            COMPLETIONS.lock().unwrap().push(Completed { server, items });
        } else if c.tokens_id != 0 && id == Some(c.tokens_id) {
            let lines = token_lines(&message["result"]["data"], &c.legend, &c.tokens_text);
            let (uri, text) = (c.tokens_uri.clone(), c.tokens_text.clone());
            c.tokens_kept.insert(uri.clone(), (text, lines.clone()));
            // Strict lock order: client -> leaf (KEPT, dropped before acquiring TOKENS).
            let is_front = KEPT.lock().unwrap().front.get(&server).map(|p| uri_of(p)) == Some(uri);
            if is_front {
                TOKENS.lock().unwrap().push(Tokened { server, lines });
            }
        }
    } else if let Some(req_method) = method.filter(|_| !message["id"].is_null()) {
        // A request of the server's own (its configuration, say): answered so that it does not wait.
        let result = server_request_result(req_method, &message["params"]);
        client.lock().unwrap().send(&json!({ "jsonrpc": "2.0", "id": message["id"], "result": result }));
    }
}

/// The tokens of an answer (`data`: five numbers a token, its line and character counted from the token before, its
/// length, its type, its modifiers) as `Tokened` holds them: by line, in characters of `text`, each of a kind kept.
fn token_lines(data: &Value, legend: &[Option<usize>], text: &str) -> Vec<(i64, String)> {
    let rows: Vec<&str> = text.split('\n').collect();
    // How many characters of a line come before a place counted in UTF-16 units.
    let chars = |row: &str, units: i64| {
        let mut seen = 0;
        row.chars().take_while(|c| { seen += c.len_utf16() as i64; seen <= units }).count() as i64
    };
    let numbers: Vec<i64> = data.as_array().into_iter().flatten().filter_map(Value::as_i64).collect();
    let mut out: Vec<(i64, String)> = Vec::new();
    let (mut line, mut at) = (0i64, 0i64);
    for token in numbers.chunks_exact(5) {
        at = if token[0] == 0 { at + token[1] } else { token[1] };
        line += token[0];
        let kind = usize::try_from(token[3]).ok().and_then(|t| legend.get(t).copied().flatten());
        let (Some(row), Some(kind)) = (usize::try_from(line).ok().and_then(|l| rows.get(l).copied()), kind) else {
            continue;
        };
        let from = chars(row, at);
        let run = format!("{from} {} {kind}", chars(row, at + token[2]) - from);
        match out.last_mut() {
            Some((l, runs)) if *l == line + 1 => {
                runs.push(' ');
                runs.push_str(&run);
            }
            _ => out.push((line + 1, run)),
        }
    }
    out
}

/// The items of a completion's answer (a list, or a `{ items }`): the `label` of each and its `detail`.
fn completion_items(result: &Value) -> Vec<(String, String)> {
    let items = result.as_array().or_else(|| result["items"].as_array());
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();
    items.into_iter().flatten().map(|i| (text(&i["label"]), text(&i["detail"]))).filter(|(label, _)| !label.is_empty()).collect()
}

/// The place of a definition's answer (a location, or several: the first; with `uri` and `range`, or `targetUri` and
/// `targetSelectionRange`) as `definition` hands it: "line\tcol\tpath", line and column from 1. "" for no place.
fn definition_place(result: &Value) -> String {
    let first = result.as_array().and_then(|all| all.first()).unwrap_or(result);
    let uri = first["uri"].as_str().or_else(|| first["targetUri"].as_str());
    let range = if first["range"].is_object() { &first["range"] } else { &first["targetSelectionRange"] };
    match (uri.and_then(path_of), range["start"]["line"].as_i64(), range["start"]["character"].as_i64()) {
        (Some(path), Some(line), Some(col)) => format!("{}\t{}\t{path}", line + 1, col + 1),
        _ => String::new(),
    }
}

/// The JSON result to send back for a server-initiated request. `workspace/configuration` expects an array of the
/// same length as `params.items`, returning `{}` per item (some servers crash on `null`); other requests receive
/// `null`.
fn server_request_result(method: &str, params: &Value) -> Value {
    if method == "workspace/configuration" {
        let count = params["items"].as_array().map_or(0, Vec::len);
        Value::Array((0..count).map(|_| json!({})).collect())
    } else {
        Value::Null
    }
}

/// The symbols of an answer (either flat `SymbolInformation` with `location`, or hierarchical `DocumentSymbol` with
/// `selectionRange`/`range` and `children`) as `symbols` hands them, a row each. One without a place is left out.
fn symbol_rows(result: &Value, default_path: &str) -> String {
    let mut out = Vec::new();
    if let Some(items) = result.as_array() {
        collect_symbols(items, "", default_path, &mut out);
    }
    out.join("\n")
}

fn collect_symbols(items: &[Value], parent: &str, default_path: &str, out: &mut Vec<String>) {
    let clean = |v: &Value| v.as_str().unwrap_or("").replace(['\t', '\n'], " ");
    for s in items {
        if s["location"].is_object() {
            let (name, container) = (clean(&s["name"]), clean(&s["containerName"]));
            let Some(path) = s["location"]["uri"].as_str().and_then(path_of) else {
                continue;
            };
            let start = &s["location"]["range"]["start"];
            let at = |part: &str| start[part].as_i64().unwrap_or(0) + 1;
            let id = if container.is_empty() { name.clone() } else { format!("{container}/{name}") };
            out.push(format!("{id}\t{name}\t{container}\t{}\t{}\t{}\t{path}", s["kind"].as_i64().unwrap_or(0), at("line"), at("character")));
        } else {
            let range = if s["selectionRange"].is_object() {
                &s["selectionRange"]
            } else if s["range"].is_object() {
                &s["range"]
            } else {
                continue;
            };
            let name = clean(&s["name"]);
            let start = &range["start"];
            let at = |part: &str| start[part].as_i64().unwrap_or(0) + 1;
            let id = if parent.is_empty() { name.clone() } else { format!("{parent}/{name}") };
            out.push(format!("{id}\t{name}\t{parent}\t{}\t{}\t{}\t{default_path}", s["kind"].as_i64().unwrap_or(0), at("line"), at("character")));
            if let Some(children) = s["children"].as_array() {
                collect_symbols(children, &id, default_path, out);
            }
        }
    }
}

/// The text of a hover's `contents`: a string, a `{ value }` (markup, or a marked string), or several of either.
fn hover_text(contents: &Value) -> String {
    match contents {
        Value::String(s) => s.clone(),
        Value::Array(all) => all.iter().map(hover_text).filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n\n"),
        Value::Object(_) => contents["value"].as_str().unwrap_or("").to_string(),
        _ => String::new(),
    }
}

fn diagnostic(d: &Value) -> Diagnostic {
    let at = |end: &str, part: &str| d["range"][end][part].as_i64().unwrap_or(0) + 1;
    let text = |v: &Value| match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let severity = match d["severity"].as_i64() {
        Some(2) => "warning",
        Some(3) => "info",
        Some(4) => "hint",
        _ => "error",
    };
    Diagnostic {
        line: at("start", "line"),
        col: at("start", "character"),
        end_line: at("end", "line"),
        end_col: at("end", "character"),
        severity: severity.to_string(),
        message: text(&d["message"]),
        source: text(&d["source"]),
        code: text(&d["code"]),
    }
}

/// `file://` and the path, each byte that is not a letter, a digit or one of `/-._~` as `%XX`.
fn uri_of(path: &str) -> String {
    let mut uri = String::from("file://");
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            uri.push(b as char);
        } else {
            uri.push_str(&format!("%{b:02X}"));
        }
    }
    uri
}

/// The path of a `file://` URI, its `%XX` read back as bytes.
fn path_of(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file://")?;
    let bytes = rest.as_bytes();
    let mut path = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let coded = if bytes[i] == b'%' { rest.get(i + 1..i + 3).and_then(|hex| u8::from_str_radix(hex, 16).ok()) } else { None };
        match coded {
            Some(b) => {
                path.push(b);
                i += 3;
            }
            None => {
                path.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(message: &str) -> Diagnostic {
        let s = String::new;
        Diagnostic { line: 1, col: 1, end_line: 1, end_col: 2, severity: "error".to_string(), message: message.to_string(), source: s(), code: s() }
    }

    #[test]
    fn only_the_file_in_front_is_handed_over() {
        let mut kept = Kept::default();
        kept.front(0, "/a.rbst");
        kept.published(0, "/b.rbst".to_string(), vec![problem("in b")]);
        kept.published(0, "/a.rbst".to_string(), vec![problem("in a")]);
        assert_eq!(kept.take(), vec![Published { server: 0, path: "/a.rbst".to_string(), items: vec![problem("in a")] }]);
        assert!(kept.take().is_empty(), "nothing new, nothing handed");
    }

    #[test]
    fn a_file_coming_in_front_brings_what_was_kept_for_it() {
        let mut kept = Kept::default();
        kept.front(0, "/a.rbst");
        kept.published(0, "/b.rbst".to_string(), vec![problem("in b")]);
        kept.take();
        kept.front(0, "/b.rbst");
        assert_eq!(kept.take(), vec![Published { server: 0, path: "/b.rbst".to_string(), items: vec![problem("in b")] }]);
        kept.front(0, "/c.rbst");
        assert_eq!(kept.take(), vec![Published { server: 0, path: "/c.rbst".to_string(), items: vec![] }], "a file nothing was published for has none");
    }

    #[test]
    fn a_file_found_clean_loses_its_diagnostics() {
        let mut kept = Kept::default();
        kept.front(0, "/a.rbst");
        kept.published(0, "/a.rbst".to_string(), vec![problem("in a")]);
        kept.take();
        kept.published(0, "/a.rbst".to_string(), vec![]);
        assert_eq!(kept.take(), vec![Published { server: 0, path: "/a.rbst".to_string(), items: vec![] }]);
    }

    #[test]
    fn a_definition_is_its_first_place_counted_from_one() {
        let place = json!({ "uri": "file:///a%20b/c.rbst", "range": { "start": { "line": 2, "character": 4 }, "end": { "line": 2, "character": 4 } } });
        assert_eq!(definition_place(&place), "3\t5\t/a b/c.rbst");
        assert_eq!(definition_place(&json!([place])), "3\t5\t/a b/c.rbst");
        assert_eq!(definition_place(&json!([place, place])), "3\t5\t/a b/c.rbst", "several: the first");
        let link = json!({
            "targetUri": "file:///a.rbst",
            "targetSelectionRange": { "start": { "line": 0, "character": 1 }, "end": { "line": 0, "character": 2 } }
        });
        assert_eq!(definition_place(&link), "1\t2\t/a.rbst");
        assert_eq!(definition_place(&Value::Null), "");
    }

    #[test]
    fn symbols_are_rows_with_the_id_of_the_one_each_is_in() {
        let at = |line: i64| json!({ "uri": "file:///a.rbst", "range": { "start": { "line": line, "character": 2 }, "end": { "line": line, "character": 2 } } });
        let found = json!([{ "name": "app", "kind": 3, "location": at(0), "containerName": "" },
                           { "name": "action go", "kind": 12, "location": at(4), "containerName": "app" }]);
        assert_eq!(symbol_rows(&found, "/a.rbst"), "app\tapp\t\t3\t1\t3\t/a.rbst\napp/action go\taction go\tapp\t12\t5\t3\t/a.rbst");
        assert_eq!(symbol_rows(&Value::Null, "/a.rbst"), "");
    }

    #[test]
    fn hierarchical_document_symbols_flatten_with_parent_ids_and_default_path() {
        let range = |line: i64, ch: i64| json!({ "start": { "line": line, "character": ch }, "end": { "line": line, "character": ch + 1 } });
        let found = json!([{
            "name": "Editor",
            "kind": 23,
            "range": range(0, 0),
            "selectionRange": range(0, 7),
            "children": [
                {
                    "name": "open",
                    "kind": 6,
                    "range": range(3, 4),
                    "children": [
                        { "name": "path", "kind": 13, "range": range(4, 8), "selectionRange": range(4, 12) }
                    ]
                }
            ]
        }]);
        assert_eq!(
            symbol_rows(&found, "/src/lib.rs"),
            "Editor\tEditor\t\t23\t1\t8\t/src/lib.rs\nEditor/open\topen\tEditor\t6\t4\t5\t/src/lib.rs\nEditor/open/path\tpath\tEditor/open\t13\t5\t13\t/src/lib.rs"
        );
    }

    #[test]
    fn language_id_matches_ruby_rust_markdown_and_fallback() {
        assert_eq!(language_id("/a/b.rbst"), "ruby");
        assert_eq!(language_id("/a/b.rb"), "ruby");
        assert_eq!(language_id("/a/b.rake"), "ruby");
        assert_eq!(language_id("/a/b.gemspec"), "ruby");
        assert_eq!(language_id("/a/Rakefile"), "ruby");
        assert_eq!(language_id("/a/Gemfile"), "ruby");
        assert_eq!(language_id("/a/Guardfile"), "ruby");
        assert_eq!(language_id("/a/lib.rs"), "rust");
        assert_eq!(language_id("/a/LIB.RS"), "rust");
        assert_eq!(language_id("/a/README.md"), "markdown");
        assert_eq!(language_id("/a/doc.markdown"), "markdown");
        assert_eq!(language_id("/a/notes.txt"), "plaintext");
        assert_eq!(language_id("/a/noext"), "plaintext");
    }

    #[test]
    fn kind_of_maps_standard_and_external_token_types() {
        for (idx, kind) in KINDS.iter().enumerate() {
            assert_eq!(kind_of(kind), Some(idx), "standard kind {kind}");
        }
        assert_eq!(kind_of("escapeSequence"), Some(1));
        assert_eq!(kind_of("boolean"), Some(3));
        assert_eq!(kind_of("struct"), Some(4));
        assert_eq!(kind_of("namespace"), Some(4));
        assert_eq!(kind_of("parameter"), Some(5));
        assert_eq!(kind_of("lifetime"), Some(5));
        assert_eq!(kind_of("field"), Some(6));
        assert_eq!(kind_of("enumMember"), Some(7));
        assert_eq!(kind_of("method"), Some(8));
        assert_eq!(kind_of("macro"), Some(8));
        assert_eq!(kind_of("procMacro"), Some(8));
        assert_eq!(kind_of("nonexistentToken"), None);
    }

    #[test]
    fn closed_clears_kept_diagnostics_and_notifies_when_in_front() {
        let mut kept = Kept::default();
        kept.front(0, "/a.rs");
        kept.published(0, "/a.rs".to_string(), vec![problem("in a")]);
        kept.published(0, "/b.rs".to_string(), vec![problem("in b")]);
        kept.take();

        // Closing a background file drops its diagnostics without notifying front.
        kept.closed(0, "/b.rs");
        assert!(kept.take().is_empty());
        assert!(!kept.by_path.contains_key(&(0, "/b.rs".to_string())));

        // Closing the front file drops its diagnostics and queues an empty update for front.
        kept.closed(0, "/a.rs");
        assert_eq!(kept.take(), vec![Published { server: 0, path: "/a.rs".to_string(), items: vec![] }]);

        // saved() on an unstarted server must not spawn or register a client.
        let unstarted = 42;
        saved(unstarted, &["/nonexistent/no-such-lsp-server"], "/tmp/foo.rs");
        assert!(CLIENTS.lock().unwrap().get(unstarted).and_then(Option::as_ref).is_none());

        // closed() clears tokens_id when the closed URI matches an in-flight semantic-tokens request.
        let srv = 43;
        let path = "/tmp/closed_tokens.rs";
        let uri = uri_of(path);
        let mut versions = HashMap::new();
        versions.insert(uri.clone(), 1);
        let client = Arc::new(Mutex::new(Client {
            ready: true,
            versions,
            last_id: 7,
            tokens_id: 7,
            tokens_text: String::from("fn main() {}"),
            tokens_uri: uri.clone(),
            ..Client::default()
        }));
        {
            let mut all = CLIENTS.lock().unwrap();
            if all.len() <= srv {
                all.resize(srv + 1, None);
            }
            all[srv] = Some(client.clone());
        }
        closed(srv, path);
        {
            let c = client.lock().unwrap();
            assert_eq!(c.tokens_id, 0);
            assert!(!c.versions.contains_key(&uri));
        }
        stop(srv);
    }

    #[test]
    fn server_request_result_answers_workspace_configuration_with_matching_objects() {
        let req = json!({ "items": [{ "section": "rust-analyzer" }, { "section": "rubyLsp" }] });
        assert_eq!(server_request_result("workspace/configuration", &req), json!([{}, {}]));
        assert_eq!(server_request_result("workspace/configuration", &json!({})), json!([]));
        assert_eq!(server_request_result("window/workDoneProgress/create", &json!({ "token": "1" })), Value::Null);
    }

    #[test]
    fn a_uri_is_read_back_as_the_path_it_was_made_of() {
        assert_eq!(uri_of("/a b/c.rbst"), "file:///a%20b/c.rbst");
        assert_eq!(path_of("file:///a%20b/c.rbst").as_deref(), Some("/a b/c.rbst"));
    }

    #[test]
    fn kept_front_empty_clears_front_and_notifies_empty_diagnostics() {
        let mut kept = Kept::default();
        kept.front(0, "/a.rbst");
        kept.published(0, "/a.rbst".to_string(), vec![problem("in a")]);
        assert_eq!(kept.take(), vec![Published { server: 0, path: "/a.rbst".to_string(), items: vec![problem("in a")] }]);

        kept.front(0, "");
        assert!(!kept.front.contains_key(&0));
        assert_eq!(kept.take(), vec![Published { server: 0, path: String::new(), items: vec![] }]);

        // Repeated empty focus does not re-notify.
        kept.front(0, "");
        assert!(kept.take().is_empty());
    }

    #[test]
    fn focus_updates_front_drains_tokens_and_cancels_inflight_tokens_request() {
        let srv = 44;
        let other = 144;
        let uri_a = uri_of("/tmp/focus_a.rb");
        let client = Arc::new(Mutex::new(Client {
            ready: true,
            last_id: 9,
            tokens_id: 9,
            tokens_text: String::from("def a; end"),
            tokens_uri: uri_a.clone(),
            ..Client::default()
        }));
        {
            let mut all = CLIENTS.lock().unwrap();
            if all.len() <= srv {
                all.resize(srv + 1, None);
            }
            all[srv] = Some(client.clone());
        }
        {
            let mut kept = KEPT.lock().unwrap();
            kept.front(srv, "/tmp/focus_a.rb");
            kept.due.retain(|&s| s != srv);
        }
        {
            let mut q = TOKENS.lock().unwrap();
            q.push(Tokened { server: srv, lines: vec![(1, "0 3 3".to_string())] });
            q.push(Tokened { server: other, lines: vec![(1, "0 1 1".to_string())] });
        }

        // Focusing the same file keeps the matching tokens_id while draining stale queued tokens for srv only.
        focus(srv, "/tmp/focus_a.rb");
        assert_eq!(client.lock().unwrap().tokens_id, 9);
        {
            let q = TOKENS.lock().unwrap();
            assert!(!q.iter().any(|t| t.server == srv));
            assert!(q.iter().any(|t| t.server == other));
        }

        // Focusing a different (e.g. non-LSP) file cancels tokens_id, drains queued tokens, and updates KEPT.front.
        TOKENS.lock().unwrap().push(Tokened { server: srv, lines: vec![(1, "0 3 3".to_string())] });
        focus(srv, "/tmp/Makefile");
        assert_eq!(client.lock().unwrap().tokens_id, 0);
        assert!(!TOKENS.lock().unwrap().iter().any(|t| t.server == srv));
        {
            let mut kept = KEPT.lock().unwrap();
            assert_eq!(kept.front.get(&srv).map(String::as_str), Some("/tmp/Makefile"));
            assert!(kept.due.contains(&srv));
            kept.due.retain(|&s| s != srv);
        }

        // Focusing empty path clears KEPT.front, cancels tokens_id, and marks srv due for empty diagnostics.
        client.lock().unwrap().tokens_id = 10;
        focus(srv, "");
        assert_eq!(client.lock().unwrap().tokens_id, 0);
        {
            let mut kept = KEPT.lock().unwrap();
            assert!(!kept.front.contains_key(&srv));
            assert!(kept.due.contains(&srv));
            kept.due.retain(|&s| s != srv);
        }

        TOKENS.lock().unwrap().retain(|t| t.server != srv && t.server != other);
        stop(srv);
    }

    #[test]
    fn focus_does_not_start_unstarted_server() {
        let srv = 45;
        {
            let mut kept = KEPT.lock().unwrap();
            kept.front(srv, "/tmp/unstarted_a.rb");
            kept.due.retain(|&s| s != srv);
        }
        TOKENS.lock().unwrap().push(Tokened { server: srv, lines: vec![(1, "0 2 3".to_string())] });

        focus(srv, "");

        assert!(CLIENTS.lock().unwrap().get(srv).and_then(Option::as_ref).is_none());
        assert!(!TOKENS.lock().unwrap().iter().any(|t| t.server == srv));
        {
            let mut kept = KEPT.lock().unwrap();
            assert!(!kept.front.contains_key(&srv));
            assert!(kept.due.contains(&srv));
            kept.due.retain(|&s| s != srv);
        }
    }

    #[test]
    fn received_semantic_tokens_ignored_when_front_changed() {
        let srv = 46;
        let path_a = "/tmp/recv_a.rb";
        let uri_a = uri_of(path_a);
        let client = Arc::new(Mutex::new(Client {
            ready: true,
            last_id: 12,
            tokens_id: 12,
            tokens_text: String::from("def"),
            tokens_uri: uri_a.clone(),
            legend: vec![Some(3)],
            ..Client::default()
        }));
        {
            let mut kept = KEPT.lock().unwrap();
            kept.front(srv, "/tmp/Makefile");
            kept.due.retain(|&s| s != srv);
        }
        let msg = json!({ "jsonrpc": "2.0", "id": 12, "result": { "data": [0, 0, 3, 0, 0] } });
        received(srv, &client, &msg);
        assert!(!TOKENS.lock().unwrap().iter().any(|t| t.server == srv), "stale tokens for non-front file must not queue");
        assert!(client.lock().unwrap().tokens_kept.contains_key(&uri_a), "valid tokens are still cached for the file");

        // When the file IS in front, the tokens are queued.
        {
            let mut kept = KEPT.lock().unwrap();
            kept.front(srv, path_a);
            kept.due.retain(|&s| s != srv);
        }
        received(srv, &client, &msg);
        {
            let mut q = TOKENS.lock().unwrap();
            let got: Vec<_> = q.iter().filter(|t| t.server == srv).map(|t| t.lines.clone()).collect();
            assert_eq!(got, vec![vec![(1, "0 3 3".to_string())]]);
            q.retain(|t| t.server != srv);
        }
        {
            let mut kept = KEPT.lock().unwrap();
            kept.front.remove(&srv);
            kept.due.retain(|&s| s != srv);
        }
    }

    #[test]
    fn the_workspace_root_the_editor_names_is_the_root_uri_not_the_starting_directory() {
        assert_eq!(workspace_root(Some("/w"), Some("/env"), Some("/cwd")).as_deref(), Some("file:///w"));
        assert_eq!(workspace_root(Some("  "), Some("/env"), Some("/cwd")).as_deref(), Some("file:///env"), "an empty root falls back");
        assert_eq!(workspace_root(None, Some(""), Some("/cwd")).as_deref(), Some("file:///cwd"));
        assert_eq!(workspace_root(None, None, None), None);
        assert_eq!(workspace_root(Some("/a b"), None, None).as_deref(), Some("file:///a%20b"));
    }

    #[test]
    fn a_hover_is_the_text_it_says_whether_markup_or_plain() {
        let markup = json!({ "contents": { "kind": "markdown", "value": "```rbst\naction go\n```" } });
        assert_eq!(hover_text(&markup["contents"]), "```rbst\naction go\n```");
        assert_eq!(hover_text(&json!("plain")), "plain");
        assert_eq!(hover_text(&json!([{ "language": "ruby", "value": "a" }, "b"])), "a\n\nb");
        assert_eq!(hover_text(&Value::Null), "");
    }

    #[test]
    fn a_completion_is_its_items_whether_listed_or_wrapped() {
        let items = json!([{ "label": "action go", "detail": "action" }, { "label": "" }, { "label": "field n" }]);
        let wanted = vec![("action go".to_string(), "action".to_string()), ("field n".to_string(), String::new())];
        assert_eq!(completion_items(&items), wanted);
        assert_eq!(completion_items(&json!({ "isIncomplete": false, "items": items.clone() })), wanted);
        assert_eq!(completion_items(&Value::Null), Vec::<(String, String)>::new());
    }

    fn runnable(path: &Path) {
        std::fs::write(path, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn the_r2r_beside_the_editor_or_named_by_r2r_bin_is_run() {
        let dir = std::env::temp_dir().join(format!("r2r-lsp-command-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let beside = dir.join(if cfg!(windows) { "r2r.exe" } else { "r2r" });
        let editor = dir.join(if cfg!(windows) { "demo_editor.exe" } else { "demo_editor" });
        let built = dir.join("r2r-built");
        for path in [&beside, &editor, &built] {
            runnable(path);
        }
        let beside_path = beside.to_string_lossy().into_owned();
        let editor_path = editor.to_string_lossy().into_owned();
        let built_path = built.to_string_lossy().into_owned();
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let nothing = dir.join("nothing");
        let nothing_path = nothing.to_string_lossy().into_owned();

        let beside_run = resolve_r2r_command(&["r2r", "lsp"], None, Some(Path::new(&editor_path)));
        assert_eq!(beside_run, vec![beside_path.clone(), "lsp".to_string()], "the r2r built beside the editor");
        assert_eq!(resolve_r2r_command(&["r2r", "lsp"], Some(" "), Some(Path::new(&editor_path))), beside_run, "an empty R2R_BIN is none");
        assert_eq!(
            resolve_r2r_command(&["r2r", "lsp"], Some(nothing_path.as_str()), Some(Path::new(&editor_path))),
            beside_run,
            "an R2R_BIN that cannot be run is passed over"
        );
        assert_eq!(
            resolve_r2r_command(&["r2r", "lsp"], Some(built_path.as_str()), Some(Path::new(&editor_path))),
            vec![built_path.clone(), "lsp".to_string()],
            "R2R_BIN wins when it can be run"
        );
        assert_eq!(
            resolve_r2r_command(&["r2r", "lsp"], None, Some(elsewhere.join("no-editor").as_path())),
            vec!["r2r".to_string(), "lsp".to_string()],
            "nothing named and nothing beside: r2r as PATH has it"
        );
        assert_eq!(
            resolve_r2r_command(&["rust-analyzer", "--stdio"], Some(built_path.as_str()), Some(Path::new(&editor_path))),
            vec!["rust-analyzer".to_string(), "--stdio".to_string()],
            "another server is run as it is"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
