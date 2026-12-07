use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Component, Path};

/// Summary of emitted-file writes performed by [`write_emitted_files`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteReport {
    pub written: usize,
    pub unchanged: usize,
}

/// Validates that `rel` is a clean relative file path without traversal or root prefixes.
pub fn validate_rel_path(rel: &str) -> Result<(), String> {
    if rel.is_empty() {
        return Err("emitted file path must not be empty".to_string());
    }
    if rel.contains('\0') {
        return Err(format!("emitted file path `{rel}` must not contain NUL bytes"));
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(format!("emitted file path `{rel}` must be relative, not absolute"));
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "emitted file path `{rel}` must not contain a Windows drive prefix"
        ));
    }
    for seg in rel.split(['/', '\\']) {
        if seg.is_empty() {
            return Err(format!(
                "emitted file path `{rel}` must not contain empty path segments"
            ));
        }
        if seg == "." || seg == ".." {
            return Err(format!(
                "emitted file path `{rel}` must not contain `{seg}` path components"
            ));
        }
    }
    for comp in Path::new(rel).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!(
                "emitted file path `{rel}` contains disallowed path component"
            ));
        }
    }
    Ok(())
}

/// Writes emitted files into `out_dir`, preserving mtime when existing content matches.
///
/// All relative paths are validated before any directory or file is created or modified.
pub fn write_emitted_files(
    out_dir: &Path,
    files: &BTreeMap<String, String>,
) -> io::Result<WriteReport> {
    for rel in files.keys() {
        validate_rel_path(rel).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    }

    let mut report = WriteReport::default();
    for (rel, content) in files {
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        match fs::read(&dest) {
            Ok(existing) if existing == content.as_bytes() => {
                report.unchanged += 1;
                continue;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::write(&dest, content.as_bytes())?;
        report.written += 1;
    }
    Ok(report)
}

/// Writes emitted binary assets into `out_dir`, preserving mtime when existing bytes match.
///
/// All relative paths are validated before any directory or file is created or modified.
pub fn write_emitted_bytes(
    out_dir: &Path,
    files: &BTreeMap<String, Vec<u8>>,
) -> io::Result<WriteReport> {
    for rel in files.keys() {
        validate_rel_path(rel).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    }

    let mut report = WriteReport::default();
    for (rel, bytes) in files {
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        match fs::read(&dest) {
            Ok(existing) if existing == *bytes => {
                report.unchanged += 1;
                continue;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::write(&dest, bytes)?;
        report.written += 1;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "r2r-core-fs-util-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn preserves_mtime_when_content_unchanged() {
        let dir = fresh_temp_dir("mtime");
        let mut files = BTreeMap::new();
        files.insert("Cargo.toml".to_string(), "[package]\nname = \"demo\"\n".to_string());
        files.insert("src/main.rs".to_string(), "fn main() {}\n".to_string());

        let r1 = write_emitted_files(&dir, &files).unwrap();
        assert_eq!(r1, WriteReport { written: 2, unchanged: 0 });

        let mtime_before = fs::metadata(dir.join("src/main.rs")).unwrap().modified().unwrap();

        let r2 = write_emitted_files(&dir, &files).unwrap();
        assert_eq!(r2, WriteReport { written: 0, unchanged: 2 });

        let mtime_after = fs::metadata(dir.join("src/main.rs")).unwrap().modified().unwrap();
        assert_eq!(mtime_before, mtime_after);

        files.insert("src/main.rs".to_string(), "fn main() { println!(\"hi\"); }\n".to_string());
        let r3 = write_emitted_files(&dir, &files).unwrap();
        assert_eq!(r3, WriteReport { written: 1, unchanged: 1 });

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_traversal_absolute_and_empty_paths_before_writing() {
        let bad_paths = [
            "",
            "../escape",
            "src/../../escape",
            "/abs",
            "\\abs",
            "C:\\windows\\file.rs",
            "C:rel.rs",
            "a//b.rs",
            "a/",
            ".",
            "./src/main.rs",
            "src/./main.rs",
            "bad\0name.rs",
        ];

        for bad in bad_paths {
            assert!(validate_rel_path(bad).is_err(), "expected refusal for {bad:?}");
        }
        assert!(validate_rel_path("src/main.rs").is_ok());
        assert!(validate_rel_path("Cargo.toml").is_ok());

        let dir = fresh_temp_dir("atomic");
        let mut files = BTreeMap::new();
        files.insert("good.rs".to_string(), "fn ok() {}\n".to_string());
        files.insert("../escape".to_string(), "bad\n".to_string());

        let err = write_emitted_files(&dir, &files).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            !dir.join("good.rs").exists(),
            "validation must reject all paths before writing any file"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_emitted_bytes_writes_skips_unchanged_and_refuses_traversal() {
        let dir = fresh_temp_dir("bytes");
        let mut files = BTreeMap::new();
        let png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff];
        files.insert("assets/logo.png".to_string(), png.clone());

        let r1 = write_emitted_bytes(&dir, &files).unwrap();
        assert_eq!(r1, WriteReport { written: 1, unchanged: 0 });
        assert_eq!(fs::read(dir.join("assets/logo.png")).unwrap(), png);
        let mtime_before = fs::metadata(dir.join("assets/logo.png")).unwrap().modified().unwrap();

        let r2 = write_emitted_bytes(&dir, &files).unwrap();
        assert_eq!(r2, WriteReport { written: 0, unchanged: 1 });
        let mtime_after = fs::metadata(dir.join("assets/logo.png")).unwrap().modified().unwrap();
        assert_eq!(mtime_before, mtime_after);

        let mut bad = BTreeMap::new();
        bad.insert("assets/ok.bin".to_string(), vec![1, 2, 3]);
        bad.insert("../escape.bin".to_string(), vec![4, 5, 6]);
        let err = write_emitted_bytes(&dir, &bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!dir.join("assets/ok.bin").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
