//! HTTP/1.1, TLS 1.3, and HTTPS-redirect server startup code generation for `src/main.rs`.

use crate::ir::AxumIr;
use r2r_tower::axum_layers_needs_outer_method_override;

fn emit_plain_serve_block(out: &mut String, indent: &str, outer_mo: bool, has_bg_tasks: bool, has_cable: bool) {
    let pad = format!("{indent}    ");
    out.push_str(&format!("{indent}let tcp = listener::bind_tcp_listener().await?;\n"));
    if outer_mo {
        out.push_str(&format!("{indent}axum::serve(tcp, app.into_make_service())\n"));
    } else {
        out.push_str(&format!("{indent}axum::serve(tcp, app)\n"));
    }
    if has_bg_tasks || has_cable {
        out.push_str(&format!("{pad}.with_graceful_shutdown(async move {{\n"));
        out.push_str(&format!("{pad}    listener::shutdown_signal().await;\n"));
        if has_bg_tasks {
            out.push_str(&format!("{pad}    let _ = jobs_shutdown_tx.send(true);\n"));
        }
        if has_cable {
            out.push_str(&format!("{pad}    crate::cable::cable_stop();\n"));
        }
        out.push_str(&format!("{pad}}})\n"));
    } else {
        out.push_str(&format!("{pad}.with_graceful_shutdown(listener::shutdown_signal())\n"));
    }
    out.push_str(&format!("{pad}.await?;\n"));
}

/// Emit TCP/TLS listener binding, HTTPS redirector, and graceful shutdown wiring into `src/main.rs`.
pub(crate) fn emit_server_startup(out: &mut String, ir: &AxumIr, has_bg_tasks: bool) {
    let outer_mo = ir.has_layers() && axum_layers_needs_outer_method_override(&ir.layers);
    if outer_mo {
        out.push_str("    use axum::ServiceExt as _;\n");
        out.push_str("    let app = layers::apply_outer_layers(app);\n");
    }
    if !ir.has_tls() {
        emit_plain_serve_block(out, "    ", outer_mo, has_bg_tasks, ir.has_cable());
        return;
    }
    out.push_str("    if tls_server::tls_certs_configured() {\n");
    out.push_str("        let server_cfg = tls_server::load_rustls_server_config().map_err(std::io::Error::other)?;\n");
    out.push_str("        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);\n");
    out.push_str("        let https_tcp = listener::bind_https_tcp_listener().await?;\n");
    out.push_str("        let idle_timeout = listener::resolve_http_idle_timeout();\n");
    if outer_mo {
        out.push_str("        let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {\n");
        out.push_str("            let mut inner = app.clone();\n");
        out.push_str("            async move {\n");
        out.push_str("                std::future::poll_fn(|cx| tower::Service::poll_ready(&mut inner, cx)).await?;\n");
        out.push_str("                tower::Service::call(&mut inner, req.map(axum::body::Body::new)).await\n");
        out.push_str("            }\n");
        out.push_str("        });\n");
    } else {
        out.push_str("        let svc = tls_server::axum_router_service(app);\n");
    }
    out.push_str("        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);\n");
    out.push_str("        tokio::spawn(async move {\n");
    out.push_str("            listener::shutdown_signal().await;\n");
    if has_bg_tasks {
        out.push_str("            let _ = jobs_shutdown_tx.send(true);\n");
    }
    if ir.has_cable() {
        out.push_str("            crate::cable::cable_stop();\n");
    }
    out.push_str("            let _ = shutdown_tx.send(true);\n");
    out.push_str("        });\n");
    out.push_str("        if let Some(tls_domain) = listener::resolve_tls_domain() {\n");
    out.push_str("            let http_tcp = listener::bind_tcp_listener().await?;\n");
    out.push_str("            let https_port = listener::resolve_https_port();\n");
    out.push_str("            let mut rx_https = shutdown_rx.clone();\n");
    out.push_str("            let mut rx_http = shutdown_rx;\n");
    out.push_str("            tokio::try_join!(\n");
    out.push_str("                tls_server::serve_https_http1(https_tcp, acceptor, svc, idle_timeout, async move {\n");
    out.push_str("                    let _ = rx_https.wait_for(|&v| v).await;\n");
    out.push_str("                }),\n");
    out.push_str("                tls_server::serve_http_redirect(http_tcp, tls_domain, https_port, async move {\n");
    out.push_str("                    let _ = rx_http.wait_for(|&v| v).await;\n");
    out.push_str("                }),\n");
    out.push_str("            )?;\n");
    out.push_str("        } else {\n");
    out.push_str("            let mut rx_https = shutdown_rx;\n");
    out.push_str("            tls_server::serve_https_http1(https_tcp, acceptor, svc, idle_timeout, async move {\n");
    out.push_str("                let _ = rx_https.wait_for(|&v| v).await;\n");
    out.push_str("            })\n");
    out.push_str("            .await?;\n");
    out.push_str("        }\n");
    out.push_str("    } else {\n");
    emit_plain_serve_block(out, "        ", outer_mo, has_bg_tasks, ir.has_cable());
    out.push_str("    }\n");
}
