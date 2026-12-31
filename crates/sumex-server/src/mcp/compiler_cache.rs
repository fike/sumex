// SPDX-License-Identifier: Apache-2.0

//! WebDAV-compatible remote `sccache` compiler cache endpoint backed by Control Plane L2 `CasStore`.
//!
//! Enforces strict worker token separation:
//! - `--kata-worker-auth-token` (Pool B): read-only (`GET`, `HEAD`, `PROPFIND`).
//! - `--worker-auth-token` (Pool A): read-write (`GET`, `HEAD`, `PROPFIND`, `PUT`, `MKCOL`).
//! - Client/admin `--auth-token` is never accepted on this plane.

use super::HttpState;
use crate::engine::{CompilerCacheAccess, CompilerCacheAuthContext};
use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sumex_core::is_valid_compiler_cache_key;

/// Parses and strictly validates a `/cache/sccache` request URI path.
/// Returns `(normalized_key, is_collection)`.
pub(super) fn parse_compiler_cache_path(raw_path: &str) -> Result<(String, bool), StatusCode> {
    let Some(after_prefix) = raw_path.strip_prefix("/cache/sccache") else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if after_prefix.is_empty() || after_prefix == "/" || after_prefix == "//" {
        return Ok((String::new(), true));
    }
    let Some(rest) = after_prefix
        .strip_prefix("//")
        .or_else(|| after_prefix.strip_prefix('/'))
    else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if let Some(dir_key) = rest.strip_suffix('/') {
        if dir_key.is_empty() || !is_valid_compiler_cache_key(dir_key) {
            return Err(StatusCode::BAD_REQUEST);
        }
        return Ok((dir_key.to_string(), true));
    }
    if !is_valid_compiler_cache_key(rest) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((rest.to_string(), false))
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn format_etag(cas_hash: &str) -> String {
    format!("\"{cas_hash}\"")
}

fn attach_object_headers(
    mut resp: Response,
    size_bytes: u64,
    cas_hash: &str,
    immutable_cache: bool,
) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(len_val) = HeaderValue::from_str(&size_bytes.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len_val);
    }
    if let Ok(etag_val) = HeaderValue::from_str(&format_etag(cas_hash)) {
        headers.insert(header::ETAG, etag_val);
    }
    if immutable_cache {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, immutable"),
        );
    }
    resp
}

fn build_propfind_collection_xml(key: &str) -> String {
    let href = if key.is_empty() {
        "/cache/sccache/".to_string()
    } else {
        format!("/cache/sccache/{key}/")
    };
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>{}</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
        escape_xml(&href)
    )
}

fn build_propfind_object_xml(key: &str, size_bytes: u64, cas_hash: &str) -> String {
    let href = format!("/cache/sccache/{key}");
    let etag = format_etag(cas_hash);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>{}</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getetag>{}</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
        escape_xml(&href),
        size_bytes,
        escape_xml(&etag)
    )
}

fn xml_multistatus_response(body: String) -> Response {
    (
        StatusCode::MULTI_STATUS,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        body,
    )
        .into_response()
}

pub(super) async fn require_compiler_cache_auth_middleware(
    State(state): State<HttpState>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let auth = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(ctx) = state.engine.verify_compiler_cache_bearer(auth) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    // Non-browser machine plane: reject any request carrying an Origin header.
    if request.headers().contains_key(header::ORIGIN) {
        return Err(StatusCode::FORBIDDEN);
    }
    super::validate_origin_and_host_for_request(
        request.headers(),
        state.engine.http_security(),
        state.engine.has_compiler_cache_auth(),
    )?;
    if !state.compiler_cache_rate_limiter.allow() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let _permit = state
        .compiler_cache_concurrency
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    request.extensions_mut().insert(ctx);
    Ok(next.run(request).await)
}

pub(super) async fn handle_compiler_cache_root(
    State(state): State<HttpState>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    handle_compiler_cache(state, uri.path(), request).await
}

pub(super) async fn handle_compiler_cache_key(
    State(state): State<HttpState>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    handle_compiler_cache(state, uri.path(), request).await
}

async fn handle_compiler_cache(state: HttpState, raw_path: &str, request: Request) -> Response {
    let Some(&auth_ctx) = request.extensions().get::<CompilerCacheAuthContext>() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let (key, is_collection) = match parse_compiler_cache_path(raw_path) {
        Ok(parsed) => parsed,
        Err(status) => return status.into_response(),
    };
    let method = request.method().clone();
    match method.as_str() {
        "GET" => {
            if is_collection {
                return StatusCode::BAD_REQUEST.into_response();
            }
            match state.engine.cas.get_compiler_cache_entry(&key).await {
                Ok(Some((meta, bytes))) => {
                    state
                        .engine
                        .metrics
                        .record_remote_compiler_cache_hit(auth_ctx.pool, bytes.len() as u64);
                    let resp = (StatusCode::OK, bytes).into_response();
                    attach_object_headers(resp, meta.size_bytes, &meta.cas_hash, true)
                }
                Ok(None) => {
                    state
                        .engine
                        .metrics
                        .record_remote_compiler_cache_miss(auth_ctx.pool);
                    StatusCode::NOT_FOUND.into_response()
                }
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        "HEAD" => {
            if is_collection {
                return StatusCode::BAD_REQUEST.into_response();
            }
            match state.engine.cas.head_compiler_cache_entry(&key).await {
                Ok(Some(meta)) => {
                    let resp = StatusCode::OK.into_response();
                    attach_object_headers(resp, meta.size_bytes, &meta.cas_hash, false)
                }
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        "PROPFIND" => {
            if is_collection {
                return xml_multistatus_response(build_propfind_collection_xml(&key));
            }
            match state.engine.cas.head_compiler_cache_entry(&key).await {
                Ok(Some(meta)) => xml_multistatus_response(build_propfind_object_xml(
                    &key,
                    meta.size_bytes,
                    &meta.cas_hash,
                )),
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        "PUT" => {
            if auth_ctx.access != CompilerCacheAccess::ReadWrite {
                return StatusCode::FORBIDDEN.into_response();
            }
            if is_collection {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let max_blob = state.engine.cas.max_blob_bytes();
            let body = match axum::body::to_bytes(request.into_body(), max_blob).await {
                Ok(bytes) => bytes,
                Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
            };
            let is_probe = key == ".sccache_check" || key.ends_with("/.sccache_check");
            let put_res = if is_probe {
                state.engine.cas.put_compiler_cache_entry(&key, &body).await
            } else {
                state
                    .engine
                    .cas
                    .put_compiler_cache_entry_if_absent(&key, &body)
                    .await
            };
            match put_res {
                Ok(meta) => {
                    state
                        .engine
                        .metrics
                        .record_remote_compiler_cache_put(auth_ctx.pool, body.len() as u64);
                    let mut resp = StatusCode::CREATED.into_response();
                    if let Ok(etag_val) = HeaderValue::from_str(&format_etag(&meta.cas_hash)) {
                        resp.headers_mut().insert(header::ETAG, etag_val);
                    }
                    resp
                }
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        "MKCOL" => {
            if auth_ctx.access != CompilerCacheAccess::ReadWrite {
                return StatusCode::FORBIDDEN.into_response();
            }
            StatusCode::CREATED.into_response()
        }
        _ => {
            if auth_ctx.access != CompilerCacheAccess::ReadWrite {
                return StatusCode::FORBIDDEN.into_response();
            }
            StatusCode::METHOD_NOT_ALLOWED.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_309_parses_paths_and_escapes_xml() {
        assert_eq!(
            parse_compiler_cache_path("/cache/sccache").unwrap(),
            (String::new(), true)
        );
        assert_eq!(
            parse_compiler_cache_path("/cache/sccache/").unwrap(),
            (String::new(), true)
        );
        assert_eq!(
            parse_compiler_cache_path("/cache/sccache//").unwrap(),
            (String::new(), true)
        );
        assert_eq!(
            parse_compiler_cache_path("/cache/sccache//.sccache_check").unwrap(),
            (".sccache_check".to_string(), false)
        );
        assert_eq!(
            parse_compiler_cache_path("/cache/sccache//a/b/").unwrap(),
            ("a/b".to_string(), true)
        );
        assert_eq!(
            parse_compiler_cache_path("/cache/sccache/a/b/").unwrap(),
            ("a/b".to_string(), true)
        );
        assert_eq!(
            parse_compiler_cache_path("/cache/sccache/a/b/obj").unwrap(),
            ("a/b/obj".to_string(), false)
        );
        for bad in [
            "/other/path",
            "/cache/sccachefoo",
            "/cache/sccache///",
            "/cache/sccache///a",
            "/cache/sccache/a//",
            "/cache/sccache/a//b",
            "/cache/sccache/../secret",
            "/cache/sccache/a%2fb",
            "/cache/sccache/a\\b",
            "/cache/sccache/a/.",
        ] {
            assert!(
                parse_compiler_cache_path(bad).is_err(),
                "expected 400 for {bad:?}"
            );
        }
        assert_eq!(
            escape_xml(r#"<a&b>"'c'"#),
            "&lt;a&amp;b&gt;&quot;&apos;c&apos;"
        );
        assert_eq!(format_etag("sha256:abc"), "\"sha256:abc\"");
    }

    #[tokio::test]
    async fn issue_309_propfind_xml_and_object_headers() {
        let root_xml = build_propfind_collection_xml("");
        assert!(root_xml.contains("<D:href>/cache/sccache/</D:href>"));
        assert!(root_xml.contains("<D:collection/>"));
        assert!(root_xml.contains(r#"xmlns:D="DAV:""#));
        assert!(root_xml.contains("HTTP/1.1 200 OK"));

        let sub_xml = build_propfind_collection_xml("a/b");
        assert!(sub_xml.contains("<D:href>/cache/sccache/a/b/</D:href>"));

        let obj_xml = build_propfind_object_xml("a/b/obj", 42, "sha256:abc");
        assert!(obj_xml.contains("<D:href>/cache/sccache/a/b/obj</D:href>"));
        assert!(obj_xml.contains("<D:getcontentlength>42</D:getcontentlength>"));
        assert!(obj_xml.contains("<D:getetag>&quot;sha256:abc&quot;</D:getetag>"));
        assert!(obj_xml.contains("<D:resourcetype/>"));

        let xml_resp = xml_multistatus_response("<ok/>".to_string());
        assert_eq!(xml_resp.status(), StatusCode::MULTI_STATUS);
        assert_eq!(
            xml_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/xml; charset=utf-8")
        );
        let xml_bytes = axum::body::to_bytes(xml_resp.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(xml_bytes.as_ref(), b"<ok/>");

        let imm_resp =
            attach_object_headers(StatusCode::OK.into_response(), 19, "sha256:deadbeef", true);
        assert_eq!(
            imm_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        assert_eq!(
            imm_resp
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("19")
        );
        assert_eq!(
            imm_resp
                .headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some("\"sha256:deadbeef\"")
        );
        assert_eq!(
            imm_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, immutable")
        );

        let head_resp =
            attach_object_headers(StatusCode::OK.into_response(), 19, "sha256:deadbeef", false);
        assert_eq!(
            head_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        assert_eq!(
            head_resp
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("19")
        );
        assert_eq!(
            head_resp
                .headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some("\"sha256:deadbeef\"")
        );
        assert!(head_resp.headers().get(header::CACHE_CONTROL).is_none());
    }

    #[tokio::test]
    async fn issue_309_webdav_router_auth_methods_and_isolation() {
        use axum::body::Body;
        use axum::http::Method;
        use std::sync::Arc;
        use sumex_core::CasStore;
        use sumex_policy::{AuditLog, SecretVault};
        use sumex_runner::LocalIsolatedRunner;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(
            crate::engine::SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                Some("admin-tok".into()),
                audit,
                None,
                SecretVault::new(),
            )
            .with_worker_auth_tokens(Some("pool-a-tok".into()), Some("pool-b-tok".into())),
        );
        let app = super::super::build_http_router(engine, None, None);

        let propfind = Method::from_bytes(b"PROPFIND").unwrap();
        let mkcol = Method::from_bytes(b"MKCOL").unwrap();
        let payload = b"compiled-artifact";

        // Middleware auth checks (kills require_compiler_cache_auth_middleware mutant)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/a/b/obj")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer admin-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .header(header::ORIGIN, "https://evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Root route checks (kills handle_compiler_cache_root mutant)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(propfind.clone())
                    .uri("/cache/sccache")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::MULTI_STATUS);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let body_str = std::str::from_utf8(&body).unwrap();
        assert!(body_str.contains("<D:href>/cache/sccache/</D:href>"));
        assert!(body_str.contains("<D:collection/>"));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(propfind.clone())
                    .uri("/cache/sccache/")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::MULTI_STATUS);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("<D:collection/>")
        );

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Key route miss paths (kills handle_compiler_cache_key & handle_compiler_cache mutants)
        for method in [Method::GET, Method::HEAD, propfind.clone()] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri("/cache/sccache/a/b/obj")
                        .header(header::HOST, "127.0.0.1:8080")
                        .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }

        // MKCOL arm & != guard
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(mkcol.clone())
                    .uri("/cache/sccache/a/b/")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(mkcol)
                    .uri("/cache/sccache/a/b/")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        // PUT arm & != guard
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::from(payload.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/a/b/")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::from(&b"x"[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::from(payload.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let put_etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        // GET arm hit
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("17")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, immutable")
        );
        assert_eq!(
            resp.headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some(put_etag.as_str())
        );
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        assert_eq!(body.as_ref(), payload);

        // HEAD arm hit & collection
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("17")
        );
        assert_eq!(
            resp.headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some(put_etag.as_str())
        );
        assert!(resp.headers().get(header::CACHE_CONTROL).is_none());
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        assert!(body.is_empty());

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri("/cache/sccache/a/b/")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // PROPFIND arm hit & sub-collection
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(propfind.clone())
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::MULTI_STATUS);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let body_str = std::str::from_utf8(&body).unwrap();
        assert!(body_str.contains("<D:href>/cache/sccache/a/b/obj</D:href>"));
        assert!(body_str.contains("<D:getcontentlength>17</D:getcontentlength>"));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(propfind)
                    .uri("/cache/sccache/a/b/")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::MULTI_STATUS);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let body_str = std::str::from_utf8(&body).unwrap();
        assert!(body_str.contains("<D:href>/cache/sccache/a/b/</D:href>"));
        assert!(body_str.contains("<D:collection/>"));

        // Fallback _ arm & != guard
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache//.sccache_check")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::from(&b"ok"[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache//.sccache_check")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), b"ok");

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::from_bytes(b"PROPFIND").unwrap())
                    .uri("/cache/sccache//")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::MULTI_STATUS);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache///a")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/cache/sccache/a/b/obj")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        // Issue #403: duplicate object PUT must preserve original bytes (non-authoritative DO NOTHING),
        // while `.sccache_check` probes may overwrite cleanly.
        let put1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/repo-x/ab/immut")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::from("orig-obj"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put1.status(), StatusCode::CREATED);
        let put2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/repo-x/ab/immut")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::from("poison-obj"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put2.status(), StatusCode::CREATED);
        let get_immut = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/repo-x/ab/immut")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_immut.status(), StatusCode::OK);
        let body_immut = axum::body::to_bytes(get_immut.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body_immut[..], b"orig-obj");

        let probe1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/repo-x/.sccache_check")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::from("p1"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(probe1.status(), StatusCode::CREATED);
        let probe2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/repo-x/.sccache_check")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                    .body(Body::from("p2"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(probe2.status(), StatusCode::CREATED);
        let get_probe = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/repo-x/.sccache_check")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, "Bearer pool-b-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_probe.status(), StatusCode::OK);
        let body_probe = axum::body::to_bytes(get_probe.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body_probe[..], b"p2");
    }

    #[tokio::test]
    async fn issue_452_duplicate_compiler_cache_puts_do_not_trigger_watermark_gc() {
        use axum::body::Body;
        use axum::http::Method;
        use std::sync::Arc;
        use sumex_core::CasStore;
        use sumex_policy::{AuditLog, SecretVault};
        use sumex_runner::LocalIsolatedRunner;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let engine = Arc::new(
            crate::engine::SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                Some("admin-tok".into()),
                audit,
                None,
                SecretVault::new(),
            )
            .with_worker_auth_tokens(Some("pool-a-tok".into()), Some("pool-b-tok".into()))
            .with_gc_compiler_cache_max_bytes(Some(100))
            .with_gc_max_bytes(None)
            .with_gc_watermark_debounce_ms(0),
        );
        engine.seed_metrics_from_cas().await.unwrap();
        let gc_handle = engine
            .spawn_periodic_gc_with_shutdown(0, 3600, Some(shutdown_rx))
            .expect("compiler_cache quota must spawn watermark GC task");
        let app = super::super::build_http_router(Arc::clone(&engine), None, None);

        let payload = vec![b'd'; 60];
        for _ in 0..5 {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri("/cache/sccache/repo-x/ab/dup")
                        .header(header::HOST, "127.0.0.1:8080")
                        .header(header::AUTHORIZATION, "Bearer pool-a-tok")
                        .body(Body::from(payload.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
        }

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let _ = shutdown_tx.send(true);
        let _ = gc_handle.await;

        let finops = engine.finops_summary(None, None).await.unwrap();
        let prom = engine.metrics.render_prometheus(&finops);
        assert!(
            prom.contains("sumex_l2_cas_watermark_gc_triggers_total 0"),
            "5 identical 60B PUTs under 100B cap must not trigger watermark GC, got:\n{prom}"
        );
    }

    #[tokio::test]
    async fn issue_455_compiler_cache_rejects_spoofed_or_missing_host_and_origin() {
        use axum::body::Body;
        use axum::http::Method;
        use std::sync::Arc;
        use sumex_core::CasStore;
        use sumex_policy::{AuditLog, SecretVault};
        use sumex_runner::LocalIsolatedRunner;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let pool_a_tok = format!("pa_{}", "a".repeat(20));
        let pool_b_tok = format!("pb_{}", "b".repeat(20));
        let engine = Arc::new(
            crate::engine::SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_worker_auth_tokens(Some(pool_a_tok.clone()), Some(pool_b_tok.clone())),
        );
        let app = super::super::build_http_router(engine, None, None);

        // Missing Host header -> 403
        let missing_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/probe/k1")
                    .header(header::AUTHORIZATION, format!("Bearer {pool_a_tok}"))
                    .body(Body::from("x"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_host.status(), StatusCode::FORBIDDEN);

        // Spoofed Host header without Origin -> 403 on PUT and GET
        for (method, tok) in [(Method::PUT, &pool_a_tok), (Method::GET, &pool_b_tok)] {
            let spoofed = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri("/cache/sccache/probe/k1")
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                        .header(header::HOST, "evil.rebind.example:8080")
                        .body(Body::from("x"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(spoofed.status(), StatusCode::FORBIDDEN);
        }

        // Same-origin Origin header is still rejected on machine plane -> 403
        let same_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/probe/k1")
                    .header(header::AUTHORIZATION, format!("Bearer {pool_b_tok}"))
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::ORIGIN, "http://127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(same_origin.status(), StatusCode::FORBIDDEN);

        // Valid loopback Host succeeds
        let ok_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/probe/k1")
                    .header(header::AUTHORIZATION, format!("Bearer {pool_a_tok}"))
                    .header(header::HOST, "127.0.0.1:8080")
                    .body(Body::from("ok"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_put.status(), StatusCode::CREATED);

        let ok_get = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/probe/k1")
                    .header(header::AUTHORIZATION, format!("Bearer {pool_b_tok}"))
                    .header(header::HOST, "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_get.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn issue_455_compiler_cache_rate_limiter_and_unauth_strict_host() {
        use axum::body::Body;
        use axum::http::Method;
        use std::sync::Arc;
        use sumex_core::CasStore;
        use sumex_policy::{AuditLog, SecretVault};
        use sumex_runner::LocalIsolatedRunner;
        use tower::ServiceExt;

        // 1. Dedicated compiler-cache rate limiter isolates /cache/sccache from /runs.
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let admin_tok = format!("adm_{}", "a".repeat(20));
        let pool_a_tok = format!("pa_{}", "p".repeat(20));
        let engine = Arc::new(
            crate::engine::SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                Some(admin_tok.clone()),
                audit,
                None,
                SecretVault::new(),
            )
            .with_worker_auth_tokens(Some(pool_a_tok.clone()), None)
            .with_http_security(crate::engine::HttpSecurityConfig {
                compiler_cache_rate_limit_per_sec: 1,
                compiler_cache_rate_limit_burst: 1,
                ..crate::engine::HttpSecurityConfig::default()
            }),
        );
        let app = super::super::build_http_router(engine, None, None);

        let first = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/cache/sccache/probe/rl1")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, format!("Bearer {pool_a_tok}"))
                    .body(Body::from("v1"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::CREATED);

        let second = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/probe/rl1")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, format!("Bearer {pool_a_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);

        let runs_ok = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/runs")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(runs_ok.status(), StatusCode::OK);

        // 2. When no compiler-cache auth token is configured, strict loopback Host is enforced
        // even if strict_loopback_host=false and allowed_hosts is empty.
        let dir2 = tempfile::tempdir().unwrap();
        let cas2 = CasStore::open(dir2.path().join("data")).await.unwrap();
        let audit2 = AuditLog::open(dir2.path().join("data/audit.jsonl")).unwrap();
        let unauth_eng = Arc::new(
            crate::engine::SumexEngine::new(
                cas2,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit2,
                None,
                SecretVault::new(),
            )
            .with_http_security(crate::engine::HttpSecurityConfig {
                strict_loopback_host: false,
                allowed_hosts: vec![],
                ..crate::engine::HttpSecurityConfig::default()
            }),
        );
        let unauth_app = super::super::build_http_router(unauth_eng, None, None);
        let rebind_resp = unauth_app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cache/sccache/probe/rl1")
                    .header(header::HOST, "evil.rebind.example:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rebind_resp.status(), StatusCode::FORBIDDEN);
    }
}
