use std::fs;
use std::net::TcpListener;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DevListen {
    pub bind: String,
    pub port: u16,
    pub fallback_from: Option<u16>,
    pub env_override: bool,
}

pub(crate) fn parse_valid_port(raw: Option<&str>) -> Option<u16> {
    raw.map(str::trim)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0)
}

pub(crate) fn parse_listener_defaults(build_dir: &Path) -> Option<(String, u16)> {
    let src = fs::read_to_string(build_dir.join("src").join("listener.rs")).ok()?;
    let mut bind = "127.0.0.1".to_string();
    let mut default_http_port: Option<u16> = None;
    let mut default_port: Option<u16> = None;

    for line in src.lines() {
        let trimmed = line.trim();
        let rest = trimmed.strip_prefix("pub ").unwrap_or(trimmed).trim_start();
        let rest = rest.strip_prefix("const ").unwrap_or(rest).trim_start();
        if let Some(after) = rest.strip_prefix("DEFAULT_BIND:") {
            if let Some((ty, val)) = after.split_once('=') {
                if ty.trim() == "&str" {
                    let raw = val.trim().trim_end_matches(';').trim();
                    if let Some(s) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                        if !s.is_empty() {
                            bind = s.to_string();
                        }
                    }
                }
            }
        } else if let Some(after) = rest.strip_prefix("DEFAULT_HTTP_PORT:") {
            if let Some((ty, val)) = after.split_once('=') {
                if ty.trim() == "Option<u16>" {
                    let raw = val.trim().trim_end_matches(';').trim();
                    if let Some(inner) = raw.strip_prefix("Some(").and_then(|s| s.strip_suffix(')')) {
                        default_http_port = parse_valid_port(Some(inner));
                    }
                }
            }
        } else if let Some(after) = rest.strip_prefix("DEFAULT_PORT:") {
            if let Some((ty, val)) = after.split_once('=') {
                if ty.trim() == "u16" {
                    let raw = val.trim().trim_end_matches(';').trim();
                    default_port = parse_valid_port(Some(raw));
                }
            }
        }
    }

    Some((bind, default_http_port.or(default_port).unwrap_or(3000)))
}

pub(crate) fn find_available_port(bind: &str, preferred: u16) -> u16 {
    for offset in 0..=16u16 {
        let Some(candidate) = preferred.checked_add(offset) else {
            break;
        };
        match TcpListener::bind((bind, candidate)) {
            Ok(listener) => {
                drop(listener);
                return candidate;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(_) => return preferred,
        }
    }
    preferred
}

pub(crate) fn resolve_dev_listen_addr(
    bind_env: Option<&str>,
    http_port_env: Option<&str>,
    port_env: Option<&str>,
    build_dir: &Path,
) -> Option<DevListen> {
    let (default_bind, default_port) = parse_listener_defaults(build_dir)?;
    let bind = bind_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_bind)
        .to_string();
    if let Some(p) = parse_valid_port(http_port_env).or_else(|| parse_valid_port(port_env)) {
        return Some(DevListen {
            bind,
            port: p,
            fallback_from: None,
            env_override: false,
        });
    }
    let chosen = find_available_port(&bind, default_port);
    let fallback_from = (chosen != default_port).then_some(default_port);
    Some(DevListen {
        bind,
        port: chosen,
        fallback_from,
        env_override: fallback_from.is_some(),
    })
}

pub(crate) fn resolve_from_env(build_dir: &Path) -> Option<DevListen> {
    let bind_env = std::env::var("BIND").ok();
    let http_port_env = std::env::var("HTTP_PORT").ok();
    let port_env = std::env::var("PORT").ok();
    resolve_dev_listen_addr(
        bind_env.as_deref(),
        http_port_env.as_deref(),
        port_env.as_deref(),
        build_dir,
    )
}

#[cfg(test)]
mod tests {
    use super::{parse_listener_defaults, parse_valid_port, resolve_dev_listen_addr, DevListen};
    use std::fs;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_tmp(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("r2r-dev-port-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn parse_listener_defaults_handles_missing_and_all_constants() {
        let dir = make_tmp("defaults");
        assert_eq!(parse_listener_defaults(&dir), None);

        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/listener.rs"),
            "pub const DEFAULT_BIND: &str = \"0.0.0.0\";\npub const DEFAULT_PORT: u16 = 8099;\n",
        )
        .unwrap();
        assert_eq!(parse_listener_defaults(&dir), Some(("0.0.0.0".to_string(), 8099)));

        fs::write(
            dir.join("src/listener.rs"),
            "pub const DEFAULT_BIND: &str = \"0.0.0.0\";\npub const DEFAULT_PORT: u16 = 8099;\npub const DEFAULT_HTTP_PORT: Option<u16> = Some(8080);\n",
        )
        .unwrap();
        assert_eq!(parse_listener_defaults(&dir), Some(("0.0.0.0".to_string(), 8080)));

        fs::write(
            dir.join("src/listener.rs"),
            "pub const DEFAULT_PORT: u16 = 0;\npub const DEFAULT_HTTP_PORT: Option<u16> = None;\n",
        )
        .unwrap();
        assert_eq!(parse_listener_defaults(&dir), Some(("127.0.0.1".to_string(), 3000)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_dev_listen_addr_precedence_and_addr_in_use() {
        assert_eq!(parse_valid_port(Some("0")), None);
        assert_eq!(parse_valid_port(Some("bad")), None);
        assert_eq!(parse_valid_port(Some(" 4123 ")), Some(4123));

        let non_web = make_tmp("non-web");
        assert_eq!(resolve_dev_listen_addr(None, Some("8080"), Some("3000"), &non_web), None);
        let _ = fs::remove_dir_all(&non_web);

        let mut occupied = None;
        let mut bound_port = 0u16;
        for _ in 0..16 {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            if port <= 65500 {
                bound_port = port;
                occupied = Some(listener);
                break;
            }
        }
        let _guard = occupied.expect("ephemeral port <= 65500 within 16 tries");

        let dir = make_tmp("precedence");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/listener.rs"),
            format!("pub const DEFAULT_BIND: &str = \"127.0.0.1\";\npub const DEFAULT_PORT: u16 = {bound_port};\n"),
        )
        .unwrap();

        assert_eq!(
            resolve_dev_listen_addr(Some("0.0.0.0"), Some("4567"), Some("4123"), &dir),
            Some(DevListen { bind: "0.0.0.0".to_string(), port: 4567, fallback_from: None, env_override: false })
        );
        assert_eq!(
            resolve_dev_listen_addr(None, Some("bad"), Some("4123"), &dir),
            Some(DevListen { bind: "127.0.0.1".to_string(), port: 4123, fallback_from: None, env_override: false })
        );

        let fallback = resolve_dev_listen_addr(None, Some("0"), Some("bad"), &dir).expect("fallback");
        assert_eq!(fallback.bind, "127.0.0.1");
        assert!(fallback.port > bound_port && fallback.port <= bound_port.saturating_add(16));
        assert_eq!(fallback.fallback_from, Some(bound_port));
        assert!(fallback.env_override);
        let _ = fs::remove_dir_all(&dir);
    }
}
