//! Scoped multicore `Par.each_line!(path, threads) do |line| ... end` lowering and runtime.

use crate::body::calls::split_call_args;
use crate::body::stdlib_stream::is_borrow_only_str_param;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{rust_local_ident, Type};
use r2r_zero::EffectMask;
use std::collections::BTreeMap;

const PAR_METHODS: &[&str] = &["each_line!", "walk!", "walk_entries!"];

pub(super) const PAR_LINE_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_par_read_wave(
    file: &mut std::fs::File,
    wave: &mut Vec<u8>,
    carry: &mut Vec<u8>,
    target: usize,
) -> Result<usize, String> {
    use std::io::Read as _;
    let mut filled = carry.len();
    if filled > 0 {
        if wave.len() < filled { wave.resize(filled, 0); }
        wave[..filled].copy_from_slice(carry);
        carry.clear();
    }
    if wave.len() < target { wave.resize(target, 0); }
    let mut eof = false;
    while filled < target {
        match file.read(&mut wave[filled..target]) {
            Ok(0) => { eof = true; break; }
            Ok(n) => { filled += n; }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    if filled == 0 {
        return Ok(0);
    }
    if !eof {
        if let Some(nl) = r2r_rfind_byte(&wave[..filled], b'\n') {
            carry.extend_from_slice(&wave[nl + 1..filled]);
            filled = nl + 1;
        } else {
            // Single line exceeds wave target: keep reading until newline or EOF.
            let mut extra = [0u8; 64 * 1024];
            loop {
                match file.read(&mut extra) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(nl) = r2r_find_byte(&extra[..n], b'\n') {
                            let need = filled + nl + 1;
                            if wave.len() < need { wave.resize(need, 0); }
                            wave[filled..need].copy_from_slice(&extra[..=nl]);
                            filled = need;
                            carry.extend_from_slice(&extra[nl + 1..n]);
                            break;
                        }
                        let need = filled + n;
                        if wave.len() < need { wave.resize(need, 0); }
                        wave[filled..need].copy_from_slice(&extra[..n]);
                        filled = need;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
    }
    Ok(filled)
}

#[allow(dead_code)]
fn r2r_par_each_line<F>(path: &str, threads: i64, chunk_fn: F) -> Result<(), String>
where
    F: Fn(&[u8]) -> Result<(), String> + Sync,
{
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let n_threads: usize = if threads <= 0 {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
    } else {
        usize::try_from(threads).unwrap_or(1).max(1)
    };
    if n_threads == 1 || file_len < 256 * 1024 {
        let target = if file_len > 0 { usize::try_from(file_len).unwrap_or(256 * 1024).clamp(4096, 256 * 1024) } else { 256 * 1024 };
        let mut wave = vec![0u8; target];
        let mut carry = Vec::new();
        loop {
            let wlen = r2r_par_read_wave(&mut file, &mut wave, &mut carry, target)?;
            if wlen == 0 { break; }
            chunk_fn(&wave[..wlen])?;
        }
        return Ok(());
    }
    const WAVE_BYTES: usize = 32 * 1024 * 1024;
    let target = usize::try_from(file_len).unwrap_or(WAVE_BYTES).clamp(256 * 1024, WAVE_BYTES);
    let mut wave = vec![0u8; target];
    let mut carry = Vec::new();
    loop {
        let wlen = r2r_par_read_wave(&mut file, &mut wave, &mut carry, target)?;
        if wlen == 0 { break; }
        let wbuf = &wave[..wlen];
        let step = wlen.div_ceil(n_threads);
        let mut chunks: Vec<&[u8]> = Vec::with_capacity(n_threads);
        let mut start = 0usize;
        for t in 0..n_threads {
            if start >= wlen { break; }
            if t + 1 == n_threads || start + step >= wlen {
                chunks.push(&wbuf[start..]);
                start = wlen;
            } else if let Some(rel) = r2r_find_byte(&wbuf[start + step..], b'\n') {
                let end = start + step + rel + 1;
                chunks.push(&wbuf[start..end]);
                start = end;
            } else {
                chunks.push(&wbuf[start..]);
                start = wlen;
            }
        }
        if chunks.len() <= 1 {
            if let Some(ch) = chunks.first() { chunk_fn(ch)?; }
            continue;
        }
        let results: Vec<Result<Vec<u8>, String>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(chunks.len());
            for ch in chunks {
                let f = &chunk_fn;
                handles.push(s.spawn(move || -> Result<Vec<u8>, String> {
                    let cap = R2rIoCaptureGuard::enter(ch.len() / 2);
                    f(ch)?;
                    Ok(cap.finish())
                }));
            }
            handles
                .into_iter()
                .map(|h| match h.join() {
                    Ok(r) => r,
                    Err(_) => Err("worker thread panicked in `Par.each_line!`".to_string()),
                })
                .collect()
        });
        for res in results {
            let buf = res?;
            if !buf.is_empty() {
                r2r_io_with_out(|w| w.write_all(&buf));
            }
        }
    }
    Ok(())
}
"#;

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_par_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        match name {
            "each_line!" => self.lower_par_each_line(call, env),
            "walk!" => self.lower_par_walk(call, env),
            "walk_entries!" => self.lower_par_walk_entries(call, env),
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `Par`"),
                name,
                PAR_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_par_each_line(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.bad(&loc, "`Par.each_line!` does not accept keyword arguments"));
        }
        if pos.len() != 2 {
            return Err(self.bad(
                &loc,
                format!("`Par.each_line!` expects 2 argument(s), got {}", pos.len()),
            ));
        }
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, "`Par.each_line!` requires a block, e.g. `|line|`"));
        };
        let param = self.extract_single_block_param(&blk, "Par.each_line!")?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), "empty `Par.each_line!` block"));
        };
        let written = crate::body::ruby_ergonomics::scan_written_names(&stmts);
        for v in &written {
            if v != &param && env.contains_key(v) {
                return Err(self.bad(
                    &blk.location(),
                    format!("cannot mutate outer variable `{v}` inside `Par.each_line!`"),
                ));
            }
        }
        let path_code = self.lower_str_arg(&pos[0], env, "Par.each_line!")?;
        let threads_code = self.lower_int_as_i64_arg(&pos[1], env, "Par.each_line!")?;
        let borrow_only = param != "_" && is_borrow_only_str_param(&stmts, &param, &written, &self.config.helpers);
        let mut inner_env = env.clone();
        if param != "_" {
            inner_env.insert(param.clone(), Type::string());
        }
        self.mark_effect(EffectMask::IO);
        self.mark_effect(EffectMask::FALLIBLE);
        self.fallible = true;
        self.escape_count += 1;
        self.require_runtime("par_line");
        self.require_runtime("stream_line");
        self.require_runtime("io_buffered");
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner_env);
        self.loop_depth -= 1;
        let body_code = body_res?;
        let (utf8_bind, bind_code) = if param == "_" {
            ("let _ =", String::new())
        } else {
            let ident = rust_local_ident(&param);
            if borrow_only {
                ("let __r2r_line =", format!("let {ident}: &str = __r2r_line; "))
            } else {
                let mut_kw = if written.contains(&param) { "mut " } else { "" };
                ("let __r2r_line =", format!("let {mut_kw}{ident} = __r2r_line.to_string(); "))
            }
        };
        let code = format!(
            "r2r_par_each_line({path_code}, {threads_code}, |__r2r_chunk: &[u8]| -> Result<(), String> {{ let mut __r2r_off: usize = 0; let __r2r_len = __r2r_chunk.len(); while __r2r_off < __r2r_len {{ let (__r2r_end, __r2r_next) = match r2r_find_byte(&__r2r_chunk[__r2r_off..], b'\\n') {{ Some(__nl) => {{ let mut __e = __r2r_off + __nl; if __e > __r2r_off && __r2r_chunk[__e - 1] == b'\\r' {{ __e -= 1; }} (__e, __r2r_off + __nl + 1) }} None => {{ let mut __e = __r2r_len; if __e > __r2r_off && __r2r_chunk[__e - 1] == b'\\r' {{ __e -= 1; }} (__e, __r2r_len) }} }}; {utf8_bind} std::str::from_utf8(&__r2r_chunk[__r2r_off..__r2r_end]).map_err(|__e| __e.to_string())?; __r2r_off = __r2r_next; {bind_code}{body_code} }} Ok(()) }})?"
        );
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }
}
