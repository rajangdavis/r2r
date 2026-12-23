pub(crate) fn emit_axum_method_override_fn(out: &mut String) {
    out.push_str(r##"
/// Outer pre-routing Tower service that rewrites `POST` requests carrying
/// `X-HTTP-Method-Override` or a form/multipart `_method` field into `PUT`, `PATCH`, or `DELETE`.
#[derive(Clone)]
pub struct MethodOverrideService<S> {
    inner: S,
}

/// Future returned by [`MethodOverrideService`], avoiding heap boxing on pass-through paths.
pub enum MethodOverrideFuture<F> {
    Pass(F),
    Override(
        std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<axum::response::Response, std::convert::Infallible>,
                    > + Send,
            >,
        >,
    ),
}

impl<F> std::future::Future for MethodOverrideFuture<F>
where
    F: std::future::Future<
            Output = Result<axum::response::Response, std::convert::Infallible>,
        > + Unpin,
{
    type Output = Result<axum::response::Response, std::convert::Infallible>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match self.get_mut() {
            Self::Pass(fut) => std::pin::Pin::new(fut).poll(cx),
            Self::Override(fut) => fut.as_mut().poll(cx),
        }
    }
}

/// Wrap an `axum::Router` with outer pre-routing middleware layers.
pub fn apply_outer_layers(router: axum::Router) -> MethodOverrideService<axum::Router> {
    MethodOverrideService { inner: router }
}

fn parse_override_method(raw: &str) -> Option<axum::http::Method> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("put") {
        Some(axum::http::Method::PUT)
    } else if trimmed.eq_ignore_ascii_case("patch") {
        Some(axum::http::Method::PATCH)
    } else if trimmed.eq_ignore_ascii_case("delete") {
        Some(axum::http::Method::DELETE)
    } else {
        None
    }
}

fn mo_contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn mo_contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    !needle_lower.is_empty()
        && haystack.len() >= needle_lower.len()
        && haystack
            .windows(needle_lower.len())
            .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

impl<S> tower::Service<axum::http::Request<axum::body::Body>> for MethodOverrideService<S>
where
    S: tower::Service<
            axum::http::Request<axum::body::Body>,
            Response = axum::response::Response,
            Error = std::convert::Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + Unpin + 'static,
{
    type Response = axum::response::Response;
    type Error = std::convert::Infallible;
    type Future = MethodOverrideFuture<S::Future>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        tower::Service::poll_ready(&mut self.inner, cx)
    }

    fn call(&mut self, mut req: axum::http::Request<axum::body::Body>) -> Self::Future {
        if req.method() != axum::http::Method::POST {
            return MethodOverrideFuture::Pass(tower::Service::call(&mut self.inner, req));
        }

        if let Some(override_method) = req
            .headers()
            .get("x-http-method-override")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_override_method)
        {
            *req.method_mut() = override_method;
            return MethodOverrideFuture::Pass(tower::Service::call(&mut self.inner, req));
        }

        let ct = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let is_form = ct.map(is_form_urlencoded).unwrap_or(false);
        let is_mp = !is_form && ct.map(is_multipart_form_data).unwrap_or(false);
        if !is_form && !is_mp {
            return MethodOverrideFuture::Pass(tower::Service::call(&mut self.inner, req));
        }
        let ct_owned = if is_mp { ct.map(str::to_string) } else { None };

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        MethodOverrideFuture::Override(Box::pin(async move {
            let (mut parts, body) = req.into_parts();
            let bytes: bytes::Bytes = match axum::body::to_bytes(body, 2 * 1024 * 1024).await {
                Ok(b) => b,
                Err(_) => {
                    let mut res = axum::response::Response::new(axum::body::Body::from(
                        "request body too large",
                    ));
                    *res.status_mut() = axum::http::StatusCode::PAYLOAD_TOO_LARGE;
                    return Ok(res);
                }
            };
            let raw_override = if is_form {
                if mo_contains_bytes(&bytes, b"_method")
                    || mo_contains_ascii_ci(&bytes, b"%5fmethod")
                {
                    extract_form_field(&bytes, "_method")
                } else {
                    None
                }
            } else if let Some(ct) = ct_owned.as_deref() {
                if mo_contains_bytes(&bytes, b"_method") {
                    extract_multipart_field(&bytes, ct, "_method")
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(m) = raw_override.as_deref().and_then(parse_override_method) {
                parts.method = m;
            }
            let rebuilt = axum::http::Request::from_parts(parts, axum::body::Body::from(bytes));
            tower::Service::call(&mut inner, rebuilt).await
        }))
    }
}
"##);
}
