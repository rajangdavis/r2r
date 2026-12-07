use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::time::Instant;

/// Timing and optional item count for a single compiler pipeline phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseRecord {
    pub name: String,
    pub micros: u64,
    pub count: Option<u64>,
}

/// Complete profiling breakdown for a single compilation unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileReport {
    pub source: String,
    #[serde(alias = "dialect")]
    pub compiler: String,
    pub total_micros: u64,
    pub source_bytes: usize,
    pub emitted_files: usize,
    pub emitted_lines: usize,
    pub files_written: Option<usize>,
    pub files_unchanged: Option<usize>,
    pub phases: Vec<PhaseRecord>,
}

impl ProfileReport {
    /// Renders a concise, deterministic human-readable breakdown of the profile report.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let total_ms = self.total_micros as f64 / 1000.0;
        let _ = writeln!(
            out,
            "profile: {} (compiler: {}) — {:.3} ms",
            self.source, self.compiler, total_ms
        );
        let _ = writeln!(
            out,
            "  input: {} bytes | emitted: {} files, {} lines",
            self.source_bytes, self.emitted_files, self.emitted_lines
        );
        if let (Some(w), Some(u)) = (self.files_written, self.files_unchanged) {
            let _ = writeln!(out, "  disk: {w} written, {u} unchanged");
        }
        if !self.phases.is_empty() {
            let _ = writeln!(out, "  phases:");
            for p in &self.phases {
                let ms = p.micros as f64 / 1000.0;
                match p.count {
                    Some(c) => {
                        let _ = writeln!(out, "    {:<20} {:>9.3} ms  (count={c})", p.name, ms);
                    }
                    None => {
                        let _ = writeln!(out, "    {:<20} {:>9.3} ms", p.name, ms);
                    }
                }
            }
        }
        out
    }
}

/// Lightweight wall-clock profiler for compiler pipeline phases.
#[derive(Debug)]
pub struct Profiler {
    source: String,
    source_bytes: usize,
    started: Instant,
    phases: Vec<PhaseRecord>,
}

impl Profiler {
    pub fn new(source: impl Into<String>, source_bytes: usize) -> Self {
        Self {
            source: source.into(),
            source_bytes,
            started: Instant::now(),
            phases: Vec::new(),
        }
    }

    pub fn time<T>(&mut self, name: impl Into<String>, f: impl FnOnce() -> T) -> T {
        let t0 = Instant::now();
        let val = f();
        let micros = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.record_phase(name, micros, None);
        val
    }

    pub fn time_counted<T>(&mut self, name: impl Into<String>, f: impl FnOnce() -> (T, u64)) -> T {
        let t0 = Instant::now();
        let (val, count) = f();
        let micros = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.record_phase(name, micros, Some(count));
        val
    }

    pub fn record_phase(&mut self, name: impl Into<String>, micros: u64, count: Option<u64>) {
        self.phases.push(PhaseRecord {
            name: name.into(),
            micros,
            count,
        });
    }

    pub fn finish(
        self,
        compiler: impl Into<String>,
        emitted_files: usize,
        emitted_lines: usize,
    ) -> ProfileReport {
        let total_micros = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        ProfileReport {
            source: self.source,
            compiler: compiler.into(),
            total_micros,
            source_bytes: self.source_bytes,
            emitted_files,
            emitted_lines,
            files_written: None,
            files_unchanged: None,
            phases: self.phases,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_phases_json_roundtrip_and_formats_text() {
        let mut profiler = Profiler::new("calc.rbst", 512);
        let ans = profiler.time("parse", || 21 + 21);
        assert_eq!(ans, 42);
        let lowered = profiler.time_counted("lower_bodies", || ("ok", 3));
        assert_eq!(lowered, "ok");
        profiler.record_phase("emit", 1250, Some(4));

        let mut report = profiler.finish("r2r-clap", 4, 180);
        report.files_written = Some(1);
        report.files_unchanged = Some(3);

        assert_eq!(report.source, "calc.rbst");
        assert_eq!(report.compiler, "r2r-clap");
        assert_eq!(report.source_bytes, 512);
        assert_eq!(report.emitted_files, 4);
        assert_eq!(report.emitted_lines, 180);
        assert_eq!(report.phases.len(), 3);
        assert_eq!(report.phases[0].name, "parse");
        assert_eq!(report.phases[0].count, None);
        assert_eq!(report.phases[1].name, "lower_bodies");
        assert_eq!(report.phases[1].count, Some(3));
        assert_eq!(report.phases[2].micros, 1250);
        assert_eq!(report.phases[2].count, Some(4));

        let json = serde_json::to_string(&report).unwrap();
        let decoded: ProfileReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, report);

        let text = report.format_text();
        assert!(text.contains("calc.rbst"));
        assert!(text.contains("r2r-clap"));
        assert!(text.contains("512 bytes"));
        assert!(text.contains("4 files, 180 lines"));
        assert!(text.contains("1 written, 3 unchanged"));
        assert!(text.contains("lower_bodies"));
        assert!(text.contains("count=3"));
        assert!(text.contains("1.250 ms"));
    }
}
