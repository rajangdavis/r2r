//! Zero-unsafe stdlib runtime helpers for `FsStat`, `FsEntry`, `Dir.entries!`, `Dir.walk!`, `Par.walk!`, and `Par.walk_entries!`.

pub(super) const FS_DIR_RUNTIME: &str = r#"
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
struct R2rFsStat {
    size: i64, disk_bytes: i64, dev: i64, ino: i64, nlink: i64, mtime_ms: i64,
    is_dir: bool, is_file: bool, is_symlink: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
struct R2rFsEntry {
    path: String, name_off: usize, depth: i64,
    is_dir: bool, is_file: bool, is_symlink: bool,
    size: i64, disk_bytes: i64, dev: i64, ino: i64, nlink: i64, mtime_ms: i64,
}

#[allow(dead_code)]
impl R2rFsEntry {
    #[inline] fn name_str(&self) -> &str { &self.path[self.name_off..] }
    #[inline] fn path_str(&self) -> &str { &self.path }
}

#[allow(dead_code)]
fn r2r_fs_meta_to_stat(meta: &std::fs::Metadata) -> R2rFsStat {
    let ft = meta.file_type();
    let len = meta.len();
    let size = i64::try_from(len).unwrap_or(i64::MAX);
    #[cfg(unix)]
    let (mtime_ms, disk_bytes, dev, ino, nlink) = {
        use std::os::unix::fs::MetadataExt as _;
        (
            meta.mtime().saturating_mul(1000).saturating_add(meta.mtime_nsec() / 1_000_000),
            i64::try_from(meta.blocks().saturating_mul(512)).unwrap_or(i64::MAX),
            meta.dev() as i64,
            meta.ino() as i64,
            i64::try_from(meta.nlink()).unwrap_or(i64::MAX),
        )
    };
    #[cfg(not(unix))]
    let (mtime_ms, disk_bytes, dev, ino, nlink) = {
        let mtime_ms = meta.modified().ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)).unwrap_or(0);
        let rounded = (len.saturating_add(511) / 512).saturating_mul(512);
        (mtime_ms, i64::try_from(rounded).unwrap_or(i64::MAX), 0i64, 0i64, 1i64)
    };
    R2rFsStat { size, disk_bytes, dev, ino, nlink, mtime_ms, is_dir: ft.is_dir(), is_file: ft.is_file(), is_symlink: ft.is_symlink() }
}

#[allow(dead_code)]
fn r2r_fs_stat(path: &str, follow: bool) -> Result<R2rFsStat, String> {
    let meta = if follow { std::fs::metadata(path) } else { std::fs::symlink_metadata(path) }.map_err(|e| e.to_string())?;
    Ok(r2r_fs_meta_to_stat(&meta))
}

#[allow(dead_code)]
fn r2r_dir_meta_dev_ino(meta: &std::fs::Metadata) -> Option<(i64, i64)> {
    #[cfg(unix)] { use std::os::unix::fs::MetadataExt as _; Some((meta.dev() as i64, meta.ino() as i64)) }
    #[cfg(not(unix))] { let _ = meta; None }
}

#[allow(dead_code)]
fn r2r_dir_dev_ino(path: &std::path::Path) -> Option<(i64, i64)> {
    std::fs::metadata(path).ok().and_then(|m| r2r_dir_meta_dev_ino(&m))
}

#[allow(dead_code)]
#[inline]
fn r2r_push_dir_sep(s: &mut String) {
    if !s.is_empty() && !s.bytes().last().is_some_and(|b| std::path::is_separator(b as char)) {
        s.push(std::path::MAIN_SEPARATOR);
    }
}

#[allow(dead_code)]
fn r2r_empty_fs_entry() -> R2rFsEntry {
    R2rFsEntry {
        path: String::with_capacity(512), name_off: 0, depth: 0,
        is_dir: false, is_file: false, is_symlink: false,
        size: 0, disk_bytes: 0, dev: 0, ino: 0, nlink: 0, mtime_ms: 0,
    }
}

#[allow(dead_code)]
fn r2r_fill_path(entry: &mut R2rFsEntry, de: &std::fs::DirEntry, prefix: &str) {
    let fname_os = de.file_name();
    let fname_lossy;
    let fname: &str = match fname_os.to_str() {
        Some(s) => s,
        None => { fname_lossy = fname_os.to_string_lossy(); &fname_lossy }
    };
    entry.path.clear();
    entry.path.push_str(prefix);
    entry.path.push_str(fname);
    entry.name_off = prefix.len();
}

#[allow(dead_code)]
fn r2r_fill_entry_from_de(
    de: &std::fs::DirEntry, prefix: &str, depth: i64, follow_symlinks: bool, do_stat: bool, need_path: bool,
    entry: &mut R2rFsEntry,
) -> Option<(bool, Option<(i64, i64)>)> {
    if !do_stat {
        let ft = de.file_type().ok()?;
        let (mut is_dir, mut is_file, is_symlink) = (ft.is_dir(), ft.is_file(), ft.is_symlink());
        let mut dev_ino = None;
        if need_path || is_dir || (follow_symlinks && is_symlink) {
            r2r_fill_path(entry, de, prefix);
            if follow_symlinks && is_symlink {
                if let Ok(m) = std::fs::metadata(&entry.path) {
                    is_dir = m.is_dir(); is_file = m.is_file();
                    if is_dir { dev_ino = r2r_dir_meta_dev_ino(&m); }
                }
            } else if follow_symlinks && is_dir {
                dev_ino = r2r_dir_dev_ino(std::path::Path::new(&entry.path));
            }
        } else {
            entry.path.clear(); entry.name_off = 0;
        }
        let descend = is_dir && (follow_symlinks || !is_symlink);
        entry.depth = depth; entry.is_dir = is_dir; entry.is_file = is_file; entry.is_symlink = is_symlink;
        entry.size = 0; entry.disk_bytes = 0; entry.dev = 0; entry.ino = 0; entry.nlink = 0; entry.mtime_ms = 0;
        return Some((descend, dev_ino));
    }
    r2r_fill_path(entry, de, prefix);
    let meta = if follow_symlinks {
        std::fs::metadata(&entry.path).or_else(|_| std::fs::symlink_metadata(&entry.path))
    } else {
        std::fs::symlink_metadata(&entry.path)
    }.ok()?;
    let st = r2r_fs_meta_to_stat(&meta);
    let descend = st.is_dir && (follow_symlinks || !st.is_symlink);
    let dev_ino = if follow_symlinks && descend { Some((st.dev, st.ino)) } else { None };
    entry.depth = depth; entry.is_dir = st.is_dir; entry.is_file = st.is_file; entry.is_symlink = st.is_symlink;
    entry.size = st.size; entry.disk_bytes = st.disk_bytes; entry.dev = st.dev; entry.ino = st.ino;
    entry.nlink = st.nlink; entry.mtime_ms = st.mtime_ms;
    Some((descend, dev_ino))
}

#[allow(dead_code)]
fn r2r_dir_entries(path: &str, do_stat: bool) -> Result<Vec<R2rFsEntry>, String> {
    let rd = std::fs::read_dir(path).map_err(|e| e.to_string())?;
    let mut prefix = path.to_string(); r2r_push_dir_sep(&mut prefix);
    let mut out = Vec::new();
    let mut scratch = r2r_empty_fs_entry();
    for item in rd {
        let de = item.map_err(|e| e.to_string())?;
        if r2r_fill_entry_from_de(&de, &prefix, 1, false, do_stat, true, &mut scratch).is_some() { out.push(scratch.clone()); }
    }
    out.sort_by(|a, b| a.name_str().cmp(b.name_str()));
    Ok(out)
}

#[allow(dead_code)]
struct R2rDirFrame { rd: std::fs::ReadDir, prefix: String, depth: i64, ancestors: Vec<(i64, i64)> }

#[allow(dead_code)]
struct R2rDirWalker {
    stack: Vec<R2rDirFrame>, max_depth: i64, hidden: bool, follow_symlinks: bool, do_stat: bool, scratch: R2rFsEntry,
}

#[allow(dead_code)]
impl R2rDirWalker {
    fn new(root: &str, max_depth: i64, hidden: bool, follow_symlinks: bool, do_stat: bool) -> Result<Self, String> {
        let rd = std::fs::read_dir(root).map_err(|e| e.to_string())?;
        let mut stack = Vec::new();
        if max_depth != 0 {
            let mut ancestors = Vec::new();
            if follow_symlinks { if let Some(di) = r2r_dir_dev_ino(std::path::Path::new(root)) { ancestors.push(di); } }
            let mut prefix = root.to_string(); r2r_push_dir_sep(&mut prefix);
            stack.push(R2rDirFrame { rd, prefix, depth: 1, ancestors });
        }
        Ok(Self { stack, max_depth, hidden, follow_symlinks, do_stat, scratch: r2r_empty_fs_entry() })
    }

    fn next_entry_ref(&mut self) -> Result<Option<&R2rFsEntry>, String> {
        loop {
            let (cur_depth, next_item) = match self.stack.last_mut() {
                Some(frame) => (frame.depth, frame.rd.next()),
                None => return Ok(None),
            };
            let de = match next_item { None => { self.stack.pop(); continue; } Some(Err(_)) => continue, Some(Ok(de)) => de };
            if !self.hidden && de.file_name().as_encoded_bytes().starts_with(b".") { continue; }
            let prefix = &self.stack.last().expect("frame").prefix;
            let Some((descend, dev_ino)) = r2r_fill_entry_from_de(
                &de, prefix, cur_depth, self.follow_symlinks, self.do_stat, true, &mut self.scratch,
            ) else { continue; };
            if descend && (self.max_depth < 0 || cur_depth < self.max_depth) {
                let cyclic = self.follow_symlinks && dev_ino.is_some_and(|di| self.stack.last().is_some_and(|f| f.ancestors.contains(&di)));
                if !cyclic {
                    if let Ok(sub_rd) = std::fs::read_dir(&self.scratch.path) {
                        let mut sub_anc = if self.follow_symlinks { self.stack.last().map(|f| f.ancestors.clone()).unwrap_or_default() } else { Vec::new() };
                        if let Some(di) = dev_ino { sub_anc.push(di); }
                        let mut sub_prefix = String::with_capacity(self.scratch.path.len() + 1);
                        sub_prefix.push_str(&self.scratch.path); r2r_push_dir_sep(&mut sub_prefix);
                        self.stack.push(R2rDirFrame { rd: sub_rd, prefix: sub_prefix, depth: cur_depth + 1, ancestors: sub_anc });
                    }
                }
            }
            return Ok(Some(&self.scratch));
        }
    }

    fn next_entry(&mut self) -> Result<Option<R2rFsEntry>, String> { Ok(self.next_entry_ref()?.cloned()) }
}
"#;

pub(super) const PAR_WALK_RUNTIME: &str = r#"
#[allow(dead_code)]
struct R2rWalkDirTask { prefix: String, depth: i64, ancestors: Vec<(i64, i64)> }

#[allow(dead_code)]
struct R2rWalkQueue { tasks: std::collections::VecDeque<R2rWalkDirTask>, active_workers: usize, aborted: bool }

#[allow(dead_code)]
struct R2rWalkShared {
    q: std::sync::Mutex<R2rWalkQueue>,
    cv: std::sync::Condvar,
    waiting: std::sync::atomic::AtomicUsize,
    aborted_flag: std::sync::atomic::AtomicBool,
}

#[allow(dead_code)]
impl R2rWalkShared {
    fn new(root: &str, max_depth: i64, follow_symlinks: bool) -> Result<Option<Self>, String> {
        let _ = std::fs::read_dir(root).map_err(|e| e.to_string())?;
        if max_depth == 0 { return Ok(None); }
        let mut root_anc = Vec::new();
        if follow_symlinks { if let Some(di) = r2r_dir_dev_ino(std::path::Path::new(root)) { root_anc.push(di); } }
        let mut prefix = root.to_string(); r2r_push_dir_sep(&mut prefix);
        let mut initial = std::collections::VecDeque::new();
        initial.push_back(R2rWalkDirTask { prefix, depth: 1, ancestors: root_anc });
        Ok(Some(Self {
            q: std::sync::Mutex::new(R2rWalkQueue { tasks: initial, active_workers: 0, aborted: false }),
            cv: std::sync::Condvar::new(),
            waiting: std::sync::atomic::AtomicUsize::new(0),
            aborted_flag: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    fn next_task(&self, local_dirs: &mut Vec<R2rWalkDirTask>, has_active: &mut bool) -> Option<R2rWalkDirTask> {
        if self.aborted_flag.load(std::sync::atomic::Ordering::Relaxed) { self.finish_worker(has_active); return None; }
        if let Some(t) = local_dirs.pop() { return Some(t); }
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        if *has_active {
            q.active_workers -= 1; *has_active = false;
            if q.tasks.is_empty() && q.active_workers == 0 { self.cv.notify_all(); return None; }
        }
        loop {
            if q.aborted || self.aborted_flag.load(std::sync::atomic::Ordering::Relaxed) { return None; }
            if let Some(t) = q.tasks.pop_front() { q.active_workers += 1; *has_active = true; return Some(t); }
            if q.active_workers == 0 { self.cv.notify_all(); return None; }
            self.waiting.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            q = self.cv.wait(q).unwrap_or_else(|e| e.into_inner());
            self.waiting.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn maybe_spill(&self, local_dirs: &mut Vec<R2rWalkDirTask>) {
        if local_dirs.len() > 1 && self.waiting.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
            let spill = local_dirs.len() / 2;
            for d in local_dirs.drain(..spill) { q.tasks.push_back(d); }
            if spill > 1 { self.cv.notify_all(); } else { self.cv.notify_one(); }
        }
    }

    fn abort(&self, has_active: &mut bool) {
        self.aborted_flag.store(true, std::sync::atomic::Ordering::Release);
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        q.aborted = true;
        if *has_active { q.active_workers -= 1; *has_active = false; }
        self.cv.notify_all();
    }

    fn finish_worker(&self, has_active: &mut bool) {
        if *has_active {
            let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
            q.active_workers -= 1; *has_active = false;
            if q.active_workers == 0 && (q.tasks.is_empty() || q.aborted || self.aborted_flag.load(std::sync::atomic::Ordering::Acquire)) {
                self.cv.notify_all();
            }
        }
    }
}

#[allow(dead_code)]
struct R2rWalkWorkerGuard<'a> { sh: &'a R2rWalkShared, active: bool }
#[allow(dead_code)]
impl Drop for R2rWalkWorkerGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            if std::thread::panicking() { self.sh.abort(&mut self.active); }
            else { self.sh.finish_worker(&mut self.active); }
        }
    }
}

#[allow(dead_code)]
fn r2r_walk_resolve_threads(threads: i64) -> usize {
    if threads <= 0 { std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) }
    else { usize::try_from(threads).unwrap_or(1).max(1) }
}

#[allow(dead_code)]
fn r2r_walk_push_subdir(
    scratch: &R2rFsEntry, depth: i64, max_depth: i64, follow_symlinks: bool,
    ancestors: &[(i64, i64)], dev_ino: Option<(i64, i64)>, local_dirs: &mut Vec<R2rWalkDirTask>,
) {
    if max_depth >= 0 && depth >= max_depth { return; }
    if follow_symlinks && dev_ino.is_some_and(|di| ancestors.contains(&di)) { return; }
    let mut sub_anc = if follow_symlinks { ancestors.to_vec() } else { Vec::new() };
    if let Some(di) = dev_ino { sub_anc.push(di); }
    let mut sub_prefix = String::with_capacity(scratch.path.len() + 1);
    sub_prefix.push_str(&scratch.path); r2r_push_dir_sep(&mut sub_prefix);
    local_dirs.push(R2rWalkDirTask { prefix: sub_prefix, depth: depth + 1, ancestors: sub_anc });
}

#[allow(dead_code)]
fn r2r_par_walk_entries(
    root: &str, threads: i64, max_depth: i64, hidden: bool, follow_symlinks: bool, do_stat: bool,
) -> Result<Vec<R2rFsEntry>, String> {
    let n_threads = r2r_walk_resolve_threads(threads);
    if n_threads == 1 {
        let mut walker = R2rDirWalker::new(root, max_depth, hidden, follow_symlinks, do_stat)?;
        let mut out = Vec::new();
        while let Some(e) = walker.next_entry_ref()? { out.push(e.clone()); }
        return Ok(out);
    }
    let Some(shared) = R2rWalkShared::new(root, max_depth, follow_symlinks)? else { return Ok(Vec::new()); };
    let parts: Vec<Vec<R2rFsEntry>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let sh = &shared;
            handles.push(s.spawn(move || -> Vec<R2rFsEntry> {
                let (mut scratch, mut local_dirs, mut out) = (r2r_empty_fs_entry(), Vec::new(), Vec::new());
                let mut wg = R2rWalkWorkerGuard { sh, active: false };
                while let Some(task) = sh.next_task(&mut local_dirs, &mut wg.active) {
                    if let Ok(rd) = std::fs::read_dir(&task.prefix) {
                        for item in rd {
                            let Ok(de) = item else { continue; };
                            if !hidden && de.file_name().as_encoded_bytes().starts_with(b".") { continue; }
                            let Some((descend, dev_ino)) = r2r_fill_entry_from_de(
                                &de, &task.prefix, task.depth, follow_symlinks, do_stat, true, &mut scratch,
                            ) else { continue; };
                            if descend { r2r_walk_push_subdir(&scratch, task.depth, max_depth, follow_symlinks, &task.ancestors, dev_ino, &mut local_dirs); }
                            out.push(scratch.clone());
                        }
                    }
                    sh.maybe_spill(&mut local_dirs);
                }
                sh.finish_worker(&mut wg.active);
                out
            }));
        }
        let mut collected = Vec::with_capacity(handles.len());
        for h in handles {
            match h.join() { Ok(v) => collected.push(v), Err(_) => return Err("worker thread panicked in `Par.walk_entries!`".to_string()) }
        }
        Ok(collected)
    })?;
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for part in parts { out.extend(part); }
    Ok(out)
}

#[allow(dead_code)]
enum R2rWalkStreamMode {
    Empty,
    Single { walker: R2rDirWalker, need_path: bool },
    Multi { rx: Option<std::sync::mpsc::Receiver<Vec<R2rFsEntry>>>, shared: std::sync::Arc<R2rWalkShared>, handles: Vec<std::thread::JoinHandle<()>> },
}

#[allow(dead_code)]
struct R2rParWalkEntriesStream { mode: R2rWalkStreamMode }

#[allow(dead_code)]
impl R2rParWalkEntriesStream {
    fn new(
        root: &str, threads: i64, max_depth: i64, hidden: bool, follow_symlinks: bool, do_stat: bool, need_path: bool,
    ) -> Result<Self, String> {
        let n_threads = r2r_walk_resolve_threads(threads);
        if n_threads == 1 {
            let walker = R2rDirWalker::new(root, max_depth, hidden, follow_symlinks, do_stat)?;
            if max_depth == 0 { return Ok(Self { mode: R2rWalkStreamMode::Empty }); }
            return Ok(Self { mode: R2rWalkStreamMode::Single { walker, need_path } });
        }
        let Some(shared_val) = R2rWalkShared::new(root, max_depth, follow_symlinks)? else { return Ok(Self { mode: R2rWalkStreamMode::Empty }); };
        let shared = std::sync::Arc::new(shared_val);
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<R2rFsEntry>>(n_threads * 4);
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let (sh, tx_w) = (std::sync::Arc::clone(&shared), tx.clone());
            handles.push(std::thread::spawn(move || {
                let (mut scratch, mut local_dirs, mut batch) = (r2r_empty_fs_entry(), Vec::new(), Vec::with_capacity(256));
                let mut wg = R2rWalkWorkerGuard { sh: &sh, active: false };
                while let Some(task) = sh.next_task(&mut local_dirs, &mut wg.active) {
                    if let Ok(rd) = std::fs::read_dir(&task.prefix) {
                        for item in rd {
                            if sh.aborted_flag.load(std::sync::atomic::Ordering::Relaxed) { sh.finish_worker(&mut wg.active); return; }
                            let Ok(de) = item else { continue; };
                            if !hidden && de.file_name().as_encoded_bytes().starts_with(b".") { continue; }
                            let Some((descend, dev_ino)) = r2r_fill_entry_from_de(
                                &de, &task.prefix, task.depth, follow_symlinks, do_stat, need_path, &mut scratch,
                            ) else { continue; };
                            if descend { r2r_walk_push_subdir(&scratch, task.depth, max_depth, follow_symlinks, &task.ancestors, dev_ino, &mut local_dirs); }
                            if need_path { batch.push(scratch.clone()); } else { batch.push(R2rFsEntry { path: String::new(), name_off: 0, ..scratch }); }
                            if batch.len() >= 256 {
                                let send_batch = std::mem::replace(&mut batch, Vec::with_capacity(256));
                                if tx_w.send(send_batch).is_err() { sh.abort(&mut wg.active); return; }
                            }
                        }
                    }
                    sh.maybe_spill(&mut local_dirs);
                }
                if !batch.is_empty() && !sh.aborted_flag.load(std::sync::atomic::Ordering::Relaxed) { let _ = tx_w.send(batch); }
                sh.finish_worker(&mut wg.active);
            }));
        }
        drop(tx);
        Ok(Self { mode: R2rWalkStreamMode::Multi { rx: Some(rx), shared, handles } })
    }

    fn next_batch(&mut self) -> Option<Vec<R2rFsEntry>> {
        match &mut self.mode {
            R2rWalkStreamMode::Empty => None,
            R2rWalkStreamMode::Single { walker, need_path } => {
                let mut batch = Vec::with_capacity(64);
                while batch.len() < 64 {
                    match walker.next_entry_ref() {
                        Ok(Some(e)) => batch.push(if *need_path { e.clone() } else { R2rFsEntry { path: String::new(), name_off: 0, ..*e } }),
                        Ok(None) | Err(_) => break,
                    }
                }
                if batch.is_empty() { None } else { Some(batch) }
            }
            R2rWalkStreamMode::Multi { rx, .. } => rx.as_ref()?.recv().ok(),
        }
    }

    fn finish(mut self) -> Result<(), String> {
        if let R2rWalkStreamMode::Multi { rx, shared, handles } = &mut self.mode {
            shared.aborted_flag.store(true, std::sync::atomic::Ordering::Release);
            { let mut q = shared.q.lock().unwrap_or_else(|e| e.into_inner()); q.aborted = true; shared.cv.notify_all(); }
            drop(rx.take());
            for h in handles.drain(..) {
                if h.join().is_err() { return Err("worker thread panicked in `Par.walk_entries!`".to_string()); }
            }
        }
        Ok(())
    }
}

#[allow(dead_code)]
impl Drop for R2rParWalkEntriesStream {
    fn drop(&mut self) {
        if let R2rWalkStreamMode::Multi { rx, shared, handles } = &mut self.mode {
            if !handles.is_empty() {
                shared.aborted_flag.store(true, std::sync::atomic::Ordering::Release);
                { let mut q = shared.q.lock().unwrap_or_else(|e| e.into_inner()); q.aborted = true; shared.cv.notify_all(); }
                drop(rx.take());
                for h in handles.drain(..) { let _ = h.join(); }
            }
        }
    }
}
"#;

pub(super) const PAR_WALK_IO_RUNTIME: &str = r#"
#[allow(dead_code)]
fn r2r_par_flush_worker_buf() {
    R2R_IO_SINK.with(|cell| {
        let mut guard = cell.borrow_mut();
        if let Some(R2rOutSink::Capture(buf)) = guard.as_mut() {
            if buf.len() >= 64 * 1024 {
                use std::io::Write as _;
                let mut out = std::io::stdout().lock();
                if let Err(e) = out.write_all(buf) {
                    if e.kind() == std::io::ErrorKind::BrokenPipe { std::process::exit(0); }
                    panic!("stdout write failed: {e}");
                }
                buf.clear();
            }
        }
    });
}

#[allow(dead_code)]
fn r2r_par_walk<F>(
    root: &str, threads: i64, max_depth: i64, hidden: bool, follow_symlinks: bool, do_stat: bool, on_entry: F,
) -> Result<(), String>
where
    F: Fn(&R2rFsEntry) -> Result<(), String> + Sync,
{
    let n_threads = r2r_walk_resolve_threads(threads);
    if n_threads == 1 {
        let mut walker = R2rDirWalker::new(root, max_depth, hidden, follow_symlinks, do_stat)?;
        while let Some(e) = walker.next_entry_ref()? { on_entry(e)?; }
        return Ok(());
    }
    let Some(shared) = R2rWalkShared::new(root, max_depth, follow_symlinks)? else { return Ok(()); };
    let main_is_capture = R2R_IO_SINK.with(|c| matches!(&*c.borrow(), Some(R2rOutSink::Capture(_))));
    if !main_is_capture { r2r_io_with_out(|w| w.flush()); }
    let results: Vec<Result<Vec<u8>, String>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let (sh, f) = (&shared, &on_entry);
            handles.push(s.spawn(move || -> Result<Vec<u8>, String> {
                let cap = R2rIoCaptureGuard::enter(64 * 1024);
                let (mut scratch, mut local_dirs, mut n_seen) = (r2r_empty_fs_entry(), Vec::new(), 0usize);
                let mut wg = R2rWalkWorkerGuard { sh, active: false };
                while let Some(task) = sh.next_task(&mut local_dirs, &mut wg.active) {
                    if let Ok(rd) = std::fs::read_dir(&task.prefix) {
                        for item in rd {
                            if sh.aborted_flag.load(std::sync::atomic::Ordering::Relaxed) {
                                sh.finish_worker(&mut wg.active); return Ok(cap.finish());
                            }
                            let Ok(de) = item else { continue; };
                            if !hidden && de.file_name().as_encoded_bytes().starts_with(b".") { continue; }
                            let Some((descend, dev_ino)) = r2r_fill_entry_from_de(
                                &de, &task.prefix, task.depth, follow_symlinks, do_stat, true, &mut scratch,
                            ) else { continue; };
                            if descend { r2r_walk_push_subdir(&scratch, task.depth, max_depth, follow_symlinks, &task.ancestors, dev_ino, &mut local_dirs); }
                            if let Err(err) = f(&scratch) { sh.abort(&mut wg.active); return Err(err); }
                            n_seen += 1;
                            if !main_is_capture && (n_seen & 255) == 0 { r2r_par_flush_worker_buf(); }
                        }
                    }
                    if !main_is_capture { r2r_par_flush_worker_buf(); }
                    sh.maybe_spill(&mut local_dirs);
                }
                sh.finish_worker(&mut wg.active);
                Ok(cap.finish())
            }));
        }
        handles.into_iter().map(|h| match h.join() {
            Ok(r) => r, Err(_) => Err("worker thread panicked in `Par.walk!`".to_string()),
        }).collect()
    });
    for res in results { let buf = res?; if !buf.is_empty() { r2r_io_with_out(|w| w.write_all(&buf)); } }
    Ok(())
}
"#;
