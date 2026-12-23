//! Rails ActiveStorage `image_variant` runtime emitter via dynamic `libvips.so.42` FFI.
#![forbid(unsafe_code)]

use crate::ir::AxumIr;

/// Return `true` when any route, controller, service, or cable body invokes `image_variant`.
pub fn ir_uses_image_variant(ir: &AxumIr) -> bool {
    let hit = |body: &str| body.contains("image_variant");
    ir.routes.iter().any(|r| hit(&r.body_source))
        || ir.not_found.as_ref().is_some_and(|r| hit(&r.body_source))
        || ir.controllers.iter().any(|c| {
            c.defs.iter().any(|d| hit(&d.body_source))
                || c.layout_locals.iter().any(|l| hit(&l.expr))
        })
        || ir.packs_cfg.services.iter().any(|s| hit(&s.body_source))
        || ir.cable.as_ref().is_some_and(|cable| {
            cable.channels.iter().any(|ch| {
                ch.stream_from.as_ref().is_some_and(|(_, b)| hit(b))
                    || ch.stream_for.as_ref().is_some_and(|(_, b)| hit(b))
                    || ch.after_subscribe.as_ref().is_some_and(|(_, b)| hit(b))
                    || ch.on_unsubscribe.as_ref().is_some_and(|(_, b)| hit(b))
                    || ch.performs.iter().any(|p| hit(&p.body_source))
            })
        })
}

/// Emit `src/image_variant.rs` implementing Rails-compatible libvips resizing and sharpening.
pub fn emit_image_variant_rs() -> String {
    IMAGE_VARIANT_TPL.to_string()
}

const IMAGE_VARIANT_TPL: &str = r##"//! Rails-compatible ActiveStorage `image_variant` runtime via `libvips.so.42`.
#![allow(dead_code)]

type SokuryuVipsImage = *mut std::ffi::c_void;

struct SokuryuVips {
    _library: libloading::Library,
    new_from_file: unsafe extern "C" fn(*const std::ffi::c_char, ...) -> SokuryuVipsImage,
    autorot: unsafe extern "C" fn(SokuryuVipsImage, *mut SokuryuVipsImage, ...) -> std::ffi::c_int,
    thumbnail_image: unsafe extern "C" fn(SokuryuVipsImage, *mut SokuryuVipsImage, std::ffi::c_int, ...) -> std::ffi::c_int,
    matrix: unsafe extern "C" fn(std::ffi::c_int, std::ffi::c_int, *const f64, std::ffi::c_int) -> SokuryuVipsImage,
    set_double: unsafe extern "C" fn(SokuryuVipsImage, *const std::ffi::c_char, f64),
    conv: unsafe extern "C" fn(SokuryuVipsImage, *mut SokuryuVipsImage, SokuryuVipsImage, ...) -> std::ffi::c_int,
    write_to_file: unsafe extern "C" fn(SokuryuVipsImage, *const std::ffi::c_char, ...) -> std::ffi::c_int,
    width: unsafe extern "C" fn(SokuryuVipsImage) -> std::ffi::c_int,
    height: unsafe extern "C" fn(SokuryuVipsImage) -> std::ffi::c_int,
    unref: unsafe extern "C" fn(*mut std::ffi::c_void),
    error_clear: unsafe extern "C" fn(),
}

// SAFETY: libvips is thread-safe once `vips_init` has run; the table holds immutable C function pointers.
#[allow(unsafe_code)]
unsafe impl Send for SokuryuVips {}
// SAFETY: libvips is thread-safe once `vips_init` has run; the table holds immutable C function pointers.
#[allow(unsafe_code)]
unsafe impl Sync for SokuryuVips {}

#[allow(unsafe_code)]
fn sokuryu_vips() -> Option<&'static SokuryuVips> {
    static VIPS: std::sync::OnceLock<Option<SokuryuVips>> = std::sync::OnceLock::new();
    VIPS.get_or_init(|| {
        // SAFETY: symbols match libvips and GObject C ABI (`vips/image.h`, `vips/resample.h`, `vips/convolution.h`, `vips/conversion.h`); `vips_init` runs once before any image call.
        unsafe {
            let library = libloading::Library::new("libvips.so.42").ok()?;
            let init: unsafe extern "C" fn(*const std::ffi::c_char) -> std::ffi::c_int = *library.get(b"vips_init\0").ok()?;
            let vips = SokuryuVips {
                new_from_file: *library.get(b"vips_image_new_from_file\0").ok()?,
                autorot: *library.get(b"vips_autorot\0").ok()?,
                thumbnail_image: *library.get(b"vips_thumbnail_image\0").ok()?,
                matrix: *library.get(b"vips_image_new_matrix_from_array\0").ok()?,
                set_double: *library.get(b"vips_image_set_double\0").ok()?,
                conv: *library.get(b"vips_conv\0").ok()?,
                write_to_file: *library.get(b"vips_image_write_to_file\0").ok()?,
                width: *library.get(b"vips_image_get_width\0").ok()?,
                height: *library.get(b"vips_image_get_height\0").ok()?,
                unref: *library.get(b"g_object_unref\0").ok()?,
                error_clear: *library.get(b"vips_error_clear\0").ok()?,
                _library: library,
            };
            if init(c"sokuryu".as_ptr()) != 0 {
                return None;
            }
            Some(vips)
        }
    })
    .as_ref()
}

#[allow(unsafe_code)]
fn sokuryu_vips_resize_to_limit(vips: &SokuryuVips, source: &str, destination: &str, width: i32, height: i32) -> Option<(i64, i64)> {
    let source = std::ffi::CString::new(source).ok()?;
    let destination = std::ffi::CString::new(destination).ok()?;
    let end: *const std::ffi::c_char = std::ptr::null();
    // SAFETY: each VipsImage handle is live until unreferenced exactly once; varargs are NULL-terminated (name, value) pairs matching libvips C types.
    unsafe {
        let input = (vips.new_from_file)(source.as_ptr(), end);
        if input.is_null() {
            (vips.error_clear)();
            return None;
        }
        let mut rotated: SokuryuVipsImage = std::ptr::null_mut();
        let failed = (vips.autorot)(input, &mut rotated, end) != 0;
        (vips.unref)(input);
        if failed {
            (vips.error_clear)();
            return None;
        }
        let mut thumbnail: SokuryuVipsImage = std::ptr::null_mut();
        let failed = (vips.thumbnail_image)(
            rotated,
            &mut thumbnail,
            width,
            c"height".as_ptr(),
            height,
            c"size".as_ptr(),
            2 as std::ffi::c_int,
            c"no_rotate".as_ptr(),
            1 as std::ffi::c_int,
            end,
        ) != 0;
        (vips.unref)(rotated);
        if failed {
            (vips.error_clear)();
            return None;
        }
        let mask_values: [f64; 9] = [-1.0, -1.0, -1.0, -1.0, 32.0, -1.0, -1.0, -1.0, -1.0];
        let mask = (vips.matrix)(3, 3, mask_values.as_ptr(), 9);
        (vips.set_double)(mask, c"scale".as_ptr(), 24.0);
        (vips.set_double)(mask, c"offset".as_ptr(), 0.0);
        let mut sharpened: SokuryuVipsImage = std::ptr::null_mut();
        let failed = (vips.conv)(thumbnail, &mut sharpened, mask, c"precision".as_ptr(), 0 as std::ffi::c_int, end) != 0;
        (vips.unref)(thumbnail);
        (vips.unref)(mask);
        if failed {
            (vips.error_clear)();
            return None;
        }
        let written = (vips.write_to_file)(sharpened, destination.as_ptr(), end) == 0;
        let size = (i64::from((vips.width)(sharpened)), i64::from((vips.height)(sharpened)));
        (vips.unref)(sharpened);
        if !written {
            (vips.error_clear)();
            return None;
        }
        Some(size)
    }
}

/// Render an ActiveStorage variant resized to `[width, height]` with integer sharpening, returning `None` if libvips or format fails.
pub async fn image_variant(path: &str, filename: &str, width: i64, height: i64) -> Option<crate::active_storage::SokuryuUpload> {
    let format = filename.rsplit_once('.').map(|(_, ext)| ext.to_ascii_lowercase())?;
    let content_type = match format.as_str() {
        "png" => "image/png",
        "webp" => "image/webp",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        _ => return None,
    };
    let (source, filename) = (path.to_string(), filename.to_string());
    let (width, height) = (i32::try_from(width).ok()?, i32::try_from(height).ok()?);
    tokio::task::spawn_blocking(move || {
        let vips = sokuryu_vips()?;
        static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temporary = std::env::temp_dir().join(format!("sokuryu_variant_{}_{serial}.{format}", std::process::id()));
        let temporary_path = temporary.to_str()?.to_string();
        let dimensions = sokuryu_vips_resize_to_limit(vips, &source, &temporary_path, width, height);
        let bytes = std::fs::read(&temporary).ok();
        let _ = std::fs::remove_file(&temporary);
        let ((variant_width, variant_height), bytes) = (dimensions?, bytes?);
        Some(crate::active_storage::SokuryuUpload {
            filename,
            content_type: content_type.to_string(),
            size: bytes.len() as i64,
            checksum: crate::active_storage::upload_checksum(&bytes),
            metadata: format!(r#"{{"identified":true,"width":{variant_width},"height":{variant_height},"analyzed":true}}"#),
            bytes,
        })
    })
    .await
    .ok()
    .flatten()
}
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::cargo_deps::collect_cargo_deps;

    #[test]
    fn image_variant_gates_libloading_and_active_storage() {
        let src = "application \"img\" do\n  get \"/v\" do\n    let _ = image_variant(\"/tmp/a.png\", \"a.webp\", 100, 100)\n    text(\"ok\")\n  end\nend\n";
        let ir = crate::compile("img.rbst", src).unwrap();
        assert!(ir_uses_image_variant(&ir));
        assert!(crate::emit::active_storage::ir_uses_active_storage(&ir));
        let deps = collect_cargo_deps(&ir);
        assert_eq!(deps.get("libloading").map(String::as_str), Some("\"0.8\""));
        assert_eq!(deps.get("md-5").map(String::as_str), Some("\"0.10\""));
        let files = crate::emit::files(&ir);
        let emitted = files.get("src/image_variant.rs").expect("image_variant.rs emitted");
        assert!(emitted.contains("pub async fn image_variant("));
        assert!(emitted.contains("SokuryuVips"));
        assert!(files.contains_key("src/active_storage.rs"));
        assert!(files["src/main.rs"].contains("mod image_variant;"));
    }
}
