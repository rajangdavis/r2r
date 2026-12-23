//! Pure-Rust background file analyzers for Sokuryu Storage (magic-byte sniffing, dimensions, PDF pages).

pub(crate) const STORAGE_ANALYZER_RUNTIME: &str = r##"#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SokuryuBlobMetadata {
    pub key: String,
    pub content_type: String,
    pub identified: bool,
    pub analyzed: bool,
    pub byte_size: usize,
    pub checksum_sha256: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub pages: Option<u32>,
    pub format: Option<String>,
    pub analyzed_at_unix: i64,
}

static BLOB_METADATA: std::sync::OnceLock<std::sync::RwLock<std::collections::HashMap<String, SokuryuBlobMetadata>>> =
    std::sync::OnceLock::new();

fn metadata_map() -> &'static std::sync::RwLock<std::collections::HashMap<String, SokuryuBlobMetadata>> {
    BLOB_METADATA.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()))
}

pub fn store_metadata(meta: SokuryuBlobMetadata) {
    if let Ok(mut g) = metadata_map().write() {
        g.insert(meta.key.clone(), meta);
    }
}

pub fn get_metadata(key: &str) -> Option<SokuryuBlobMetadata> {
    metadata_map().read().ok()?.get(key).cloned()
}

fn analyzer_now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn scan_jpeg_dims(data: &[u8]) -> (Option<u32>, Option<u32>) {
    let mut i = 2usize;
    while i < data.len() {
        if data[i] != 0xFF { i += 1; continue; }
        while i < data.len() && data[i] == 0xFF { i += 1; }
        if i >= data.len() { break; }
        let m = data[i];
        i += 1;
        if m == 0xD9 || m == 0xDA { break; }
        if m == 0x00 || m == 0x01 || (0xD0..=0xD8).contains(&m) { continue; }
        if i + 2 > data.len() { break; }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() { break; }
        if matches!(m, 0xC0 | 0xC1 | 0xC2) && seg_len >= 7 {
            let h = u16::from_be_bytes([data[i + 3], data[i + 4]]) as u32;
            let w = u16::from_be_bytes([data[i + 5], data[i + 6]]) as u32;
            return (Some(w), Some(h));
        }
        i += seg_len;
    }
    (None, None)
}

fn parse_webp_dims(data: &[u8]) -> (Option<u32>, Option<u32>) {
    if data.len() >= 30 && &data[12..16] == b"VP8 " && data[23..26] == [0x9d, 0x01, 0x2a] {
        let w = (u16::from_le_bytes([data[26], data[27]]) & 0x3fff) as u32;
        let h = (u16::from_le_bytes([data[28], data[29]]) & 0x3fff) as u32;
        return (Some(w), Some(h));
    }
    if data.len() >= 25 && &data[12..16] == b"VP8L" && data[20] == 0x2f {
        let bits = u32::from_le_bytes([data[21], data[22], data[23], data[24]]);
        return (Some((bits & 0x3FFF) + 1), Some(((bits >> 14) & 0x3FFF) + 1));
    }
    if data.len() >= 30 && &data[12..16] == b"VP8X" {
        let w = (data[24] as u32 | ((data[25] as u32) << 8) | ((data[26] as u32) << 16)) + 1;
        let h = (data[27] as u32 | ((data[28] as u32) << 8) | ((data[29] as u32) << 16)) + 1;
        return (Some(w), Some(h));
    }
    (None, None)
}

fn parse_svg_attr(tag: &str, attr: &str) -> Option<u32> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{attr}=");
    let mut start = 0usize;
    while let Some(pos) = lower[start..].find(&needle) {
        let abs = start + pos;
        if abs == 0 || lower.as_bytes()[abs - 1].is_ascii_whitespace() {
            let rest = tag[abs + needle.len()..].trim_start();
            let q = rest.chars().next()?;
            if q == '"' || q == '\'' {
                let inner = &rest[1..];
                let end = inner.find(q)?;
                let num: String = inner[..end].trim().chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(v) = num.parse::<u32>() { return Some(v); }
            }
        }
        start = abs + needle.len();
    }
    None
}

fn parse_svg_dims(head: &str) -> (Option<u32>, Option<u32>) {
    let w = parse_svg_attr(head, "width");
    let h = parse_svg_attr(head, "height");
    if w.is_some() && h.is_some() { return (w, h); }
    let lower = head.to_ascii_lowercase();
    if let Some(pos) = lower.find("viewbox=") {
        let rest = head[pos + 8..].trim_start();
        if let Some(q) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
            if let Some(end) = rest[1..].find(q) {
                let nums: Vec<f64> = rest[1..1 + end]
                    .split(|c: char| c.is_ascii_whitespace() || c == ',')
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| s.parse::<f64>().ok())
                    .collect();
                if nums.len() >= 4 && nums[2] > 0.0 && nums[3] > 0.0 {
                    return (w.or(Some(nums[2].round() as u32)), h.or(Some(nums[3].round() as u32)));
                }
            }
        }
    }
    (w, h)
}

fn count_pdf_pages(data: &[u8]) -> u32 {
    let mut count = 0u32;
    let mut i = 0usize;
    while i + 5 <= data.len() {
        if &data[i..i + 5] == b"/Type" {
            let mut j = i + 5;
            while j < data.len() && matches!(data[j], b' ' | b'\t' | b'\r' | b'\n') { j += 1; }
            if data.get(j..j + 5) == Some(b"/Page") && data.get(j + 5).copied().is_none_or(|b| !b.is_ascii_alphanumeric()) {
                count = count.saturating_add(1);
            }
            i = j;
        } else { i += 1; }
    }
    count
}

/// Inspect raw bytes to identify format, content type, image dimensions, and PDF page count.
pub fn analyze_bytes(key: &str, declared_content_type: Option<&str>, data: &[u8]) -> SokuryuBlobMetadata {
    let (mut ct, mut fmt, mut width, mut height, mut pages) = (None, None, None, None, None);
    if data.len() >= 24 && data.starts_with(b"\x89PNG\r\n\x1a\n") {
        ct = Some("image/png"); fmt = Some("png");
        width = Some(u32::from_be_bytes([data[16], data[17], data[18], data[19]]));
        height = Some(u32::from_be_bytes([data[20], data[21], data[22], data[23]]));
    } else if data.len() >= 10 && (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        ct = Some("image/gif"); fmt = Some("gif");
        width = Some(u16::from_le_bytes([data[6], data[7]]) as u32);
        height = Some(u16::from_le_bytes([data[8], data[9]]) as u32);
    } else if data.len() >= 2 && data[0] == 0xFF && data[1] == 0xD8 {
        ct = Some("image/jpeg"); fmt = Some("jpeg");
        (width, height) = scan_jpeg_dims(data);
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        ct = Some("image/webp"); fmt = Some("webp");
        (width, height) = parse_webp_dims(data);
    } else if data.len() >= 26 && &data[0..2] == b"BM" {
        ct = Some("image/bmp"); fmt = Some("bmp");
        width = Some(i32::from_le_bytes([data[18], data[19], data[20], data[21]]).unsigned_abs());
        height = Some(i32::from_le_bytes([data[22], data[23], data[24], data[25]]).unsigned_abs());
    } else if data.starts_with(b"%PDF-") {
        ct = Some("application/pdf"); fmt = Some("pdf");
        pages = Some(count_pdf_pages(data));
    } else if data.len() >= 12 && &data[4..8] == b"ftyp" {
        ct = Some("video/mp4"); fmt = Some("mp4");
    } else if data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        ct = Some("video/webm"); fmt = Some("webm");
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        ct = Some("audio/wav"); fmt = Some("wav");
    } else if data.starts_with(b"OggS") {
        ct = Some("audio/ogg"); fmt = Some("ogg");
    } else if data.starts_with(b"fLaC") {
        ct = Some("audio/flac"); fmt = Some("flac");
    } else if data.starts_with(b"ID3") || (data.len() >= 2 && data[0] == 0xFF && matches!(data[1], 0xFB | 0xF3 | 0xF2)) {
        ct = Some("audio/mpeg"); fmt = Some("mp3");
    } else if let Ok(s) = std::str::from_utf8(&data[..data.len().min(2048)]) {
        if s.to_ascii_lowercase().contains("<svg") {
            ct = Some("image/svg+xml"); fmt = Some("svg");
            (width, height) = parse_svg_dims(s);
        }
    }
    let identified = ct.is_some();
    let content_type = ct
        .map(str::to_string)
        .or_else(|| declared_content_type.filter(|s| !s.is_empty()).map(str::to_string))
        .unwrap_or_else(|| "application/octet-stream".to_string());
    SokuryuBlobMetadata {
        key: key.to_string(),
        content_type,
        identified,
        analyzed: true,
        byte_size: data.len(),
        checksum_sha256: compute_sha256_hex(data),
        width, height, pages,
        format: fmt.map(str::to_string),
        analyzed_at_unix: analyzer_now_unix(),
    }
}

impl StorageService {
    pub async fn analyze(&self, key: &str, declared_ct: Option<&str>) -> Result<SokuryuBlobMetadata, String> {
        let bytes = self.get(key).await?;
        let meta = analyze_bytes(key, declared_ct, &bytes);
        store_metadata(meta.clone());
        Ok(meta)
    }
    pub fn metadata(&self, key: &str) -> Option<SokuryuBlobMetadata> { get_metadata(key) }
    pub fn store_metadata(&self, meta: SokuryuBlobMetadata) { store_metadata(meta); }
}
"##;
