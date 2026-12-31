// SPDX-License-Identifier: Apache-2.0

//! Embedded `molock`-compatible HTTP/SSE/fault-injection sidecar server with
//! `X-Molock-Session` isolation and `/__molock/requests/verify` assertions.

use crate::RunnerError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Maximum bytes read from any single loopback HTTP request or response.
pub const MAX_MOLOCK_HTTP_BYTES: usize = 64 * 1024;

pub(crate) fn exceeds_http_cap(current_len: usize, incoming_len: usize) -> bool {
    current_len.saturating_add(incoming_len) > MAX_MOLOCK_HTTP_BYTES
}
/// Maximum injected fault delay supported by a mock route (`30s`).
pub const MAX_MOLOCK_DELAY_MS: u64 = 30_000;
/// Maximum concurrent accepted TCP connections allowed by [`EmbeddedMolockServer`].
pub const MAX_MOLOCK_CONCURRENT_CONNECTIONS: usize = 64;
/// Lowercase header name carrying the per-step `molock` isolation token.
pub const MOLOCK_SESSION_HEADER: &str = "x-molock-session";

fn default_status_200() -> u16 {
    200
}

fn default_content_type() -> String {
    "application/json".to_string()
}

/// Declarative HTTP/SSE/fault-injection route served by [`EmbeddedMolockServer`].
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct MolockRoute {
    pub method: String,
    pub path: String,
    #[serde(default = "default_status_200")]
    pub status: u16,
    #[serde(default)]
    pub body: String,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub fault: Option<String>,
    #[serde(default)]
    pub sse_events: Vec<String>,
    #[serde(default)]
    pub expect_calls: Option<usize>,
}

/// Route table loaded from a `molock` service's `config_path` JSON file.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MolockConfig {
    #[serde(default)]
    pub routes: Vec<MolockRoute>,
}

/// Parsed subset of an HTTP/1.x request over loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Parsed subset of an HTTP/1.x response over loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpResponse {
    pub status: u16,
    pub body: String,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parses a raw HTTP/1.x request bounded by [`MAX_MOLOCK_HTTP_BYTES`].
pub fn parse_http_request(raw: &[u8]) -> Result<ParsedHttpRequest, &'static str> {
    if raw.len() > MAX_MOLOCK_HTTP_BYTES {
        return Err("http request exceeds maximum size");
    }
    let header_end = find_header_end(raw).ok_or("incomplete http headers")?;
    let head = std::str::from_utf8(raw.get(..header_end).unwrap_or_default())
        .map_err(|_| "non-utf8 http headers")?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing http method")?.to_string();
    let target = parts.next().ok_or("missing http target")?;
    let version = parts.next().ok_or("missing http version")?;
    if !version.starts_with("HTTP/1.") {
        return Err("unsupported http version");
    }
    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = raw.get(header_end + 4..).unwrap_or_default().to_vec();
    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

/// Parses a raw HTTP/1.x response into status code and UTF-8 body string.
pub fn parse_http_response(raw: &[u8]) -> Result<ParsedHttpResponse, &'static str> {
    if raw.len() > MAX_MOLOCK_HTTP_BYTES {
        return Err("http response exceeds maximum size");
    }
    let header_end = find_header_end(raw).ok_or("incomplete http response headers")?;
    let head = std::str::from_utf8(raw.get(..header_end).unwrap_or_default())
        .map_err(|_| "non-utf8 http response headers")?;
    let status_line = head.split("\r\n").next().ok_or("missing status line")?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or("missing http version")?;
    if !version.starts_with("HTTP/1.") {
        return Err("unsupported http response version");
    }
    let status = parts
        .next()
        .ok_or("missing status code")?
        .parse::<u16>()
        .map_err(|_| "invalid status code")?;
    let body = String::from_utf8_lossy(raw.get(header_end + 4..).unwrap_or_default()).into_owned();
    Ok(ParsedHttpResponse { status, body })
}

fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Formats an HTTP/1.1 response with `Connection: close` and CRLF-sanitized headers.
pub fn format_http_response(
    status: u16,
    content_type: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        reason_phrase(status),
        sanitize_header_value(content_type),
        body.len()
    );
    for (k, v) in headers {
        let clean_k = sanitize_header_value(k);
        if clean_k.is_empty()
            || clean_k.eq_ignore_ascii_case("content-length")
            || clean_k.eq_ignore_ascii_case("content-type")
            || clean_k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        out.push_str(&format!("{clean_k}: {}\r\n", sanitize_header_value(v)));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// Formats SSE event payloads (`data: <event>\n\n`), sanitizing newlines to prevent frame splitting.
pub fn format_sse_body(events: &[String]) -> String {
    let mut out = String::new();
    for event in events {
        let clean = sanitize_header_value(event);
        out.push_str("data: ");
        out.push_str(&clean);
        out.push_str("\n\n");
    }
    out
}

/// Verifies every route with `expect_calls` matches its recorded request count.
pub fn evaluate_molock_verify(routes: &[MolockRoute], counts: &[usize]) -> Result<(), String> {
    let mut mismatches = Vec::new();
    for (idx, route) in routes.iter().enumerate() {
        if let Some(expected) = route.expect_calls {
            let actual = counts.get(idx).copied().unwrap_or(0);
            if actual != expected {
                mismatches.push(format!(
                    "{} {} expected {} call(s), got {}",
                    route.method, route.path, expected, actual
                ));
            }
        }
    }
    if mismatches.is_empty() {
        Ok(())
    } else {
        Err(mismatches.join("; "))
    }
}

pub(crate) fn route_matches(route: &MolockRoute, method: &str, path: &str) -> bool {
    route.method.eq_ignore_ascii_case(method) && route.path == path
}

pub(crate) fn check_session_header(
    expected_session: Option<&str>,
    headers: &BTreeMap<String, String>,
) -> bool {
    match expected_session {
        Some(expected) => headers
            .get(MOLOCK_SESSION_HEADER)
            .is_some_and(|actual| actual == expected),
        None => true,
    }
}

pub(crate) fn clamped_delay_ms(delay_ms: u64) -> u64 {
    delay_ms.min(MAX_MOLOCK_DELAY_MS)
}

pub(crate) fn nonzero_delay(delay_ms: u64) -> Option<Duration> {
    let clamped = clamped_delay_ms(delay_ms);
    (clamped > 0).then(|| Duration::from_millis(clamped))
}

async fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, &'static str> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| "tcp read failed")?;
        if n == 0 {
            break;
        }
        if exceeds_http_cap(buf.len(), n) {
            return Err("http request exceeds maximum size");
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if expected_total.is_none()
            && let Some(end) = find_header_end(&buf)
        {
            let head = std::str::from_utf8(buf.get(..end).unwrap_or_default())
                .map_err(|_| "non-utf8 http headers")?;
            let content_len = head
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let total = end
                .checked_add(4)
                .and_then(|v| v.checked_add(content_len))
                .ok_or("content-length overflow")?;
            if total > MAX_MOLOCK_HTTP_BYTES {
                return Err("http request exceeds maximum size");
            }
            expected_total = Some(total);
        }
        if let Some(total) = expected_total
            && buf.len() >= total
        {
            break;
        }
    }
    parse_http_request(&buf)
}

async fn handle_connection(
    mut stream: TcpStream,
    routes: Arc<Vec<MolockRoute>>,
    counts: Arc<Mutex<Vec<usize>>>,
    session_token: Option<String>,
) {
    let Ok(Ok(req)) =
        tokio::time::timeout(Duration::from_secs(5), read_http_request(&mut stream)).await
    else {
        return;
    };

    if req.path == "/__molock/health" && req.method.eq_ignore_ascii_case("GET") {
        let resp = format_http_response(
            200,
            "application/json",
            &BTreeMap::new(),
            br#"{"status":"ok"}"#,
        );
        let _ = stream.write_all(&resp).await;
        return;
    }

    if !check_session_header(session_token.as_deref(), &req.headers) {
        let resp = format_http_response(
            403,
            "application/json",
            &BTreeMap::new(),
            br#"{"error":"missing or invalid X-Molock-Session"}"#,
        );
        let _ = stream.write_all(&resp).await;
        return;
    }

    if req.path == "/__molock/requests/verify" && req.method.eq_ignore_ascii_case("GET") {
        let snapshot = counts.lock().map(|c| c.clone()).unwrap_or_default();
        let resp = match evaluate_molock_verify(&routes, &snapshot) {
            Ok(()) => format_http_response(
                200,
                "application/json",
                &BTreeMap::new(),
                br#"{"verified":true}"#,
            ),
            Err(err) => {
                let body = serde_json::json!({ "verified": false, "error": err }).to_string();
                format_http_response(409, "application/json", &BTreeMap::new(), body.as_bytes())
            }
        };
        let _ = stream.write_all(&resp).await;
        return;
    }

    let matched = routes
        .iter()
        .enumerate()
        .find(|(_, route)| route_matches(route, &req.method, &req.path));
    let Some((idx, route)) = matched else {
        let resp = format_http_response(
            404,
            "application/json",
            &BTreeMap::new(),
            br#"{"error":"no matching molock route"}"#,
        );
        let _ = stream.write_all(&resp).await;
        return;
    };

    if let Ok(mut guard) = counts.lock()
        && let Some(slot) = guard.get_mut(idx)
    {
        *slot += 1;
    }

    if let Some(delay) = nonzero_delay(route.delay_ms) {
        tokio::time::sleep(delay).await;
    }
    if route.fault.as_deref() == Some("reset") {
        drop(stream);
        return;
    }
    let resp = if !route.sse_events.is_empty() {
        let sse = format_sse_body(&route.sse_events);
        format_http_response(
            route.status,
            "text/event-stream",
            &route.headers,
            sse.as_bytes(),
        )
    } else {
        format_http_response(
            route.status,
            &route.content_type,
            &route.headers,
            route.body.as_bytes(),
        )
    };
    let _ = stream.write_all(&resp).await;
}

/// Performs a bounded loopback HTTP/1.1 `GET` request against `127.0.0.1:{port}{path}`.
pub async fn http_get_loopback(
    port: u16,
    path: &str,
    session_token: Option<&str>,
    timeout: Duration,
) -> Result<ParsedHttpResponse, RunnerError> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            RunnerError::ServiceFailed(format!("timed out connecting to 127.0.0.1:{port}"))
        })?
        .map_err(|e| {
            RunnerError::ServiceFailed(format!("failed to connect to 127.0.0.1:{port}: {e}"))
        })?;

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n",
        sanitize_header_value(path)
    );
    if let Some(tok) = session_token {
        req.push_str(&format!(
            "X-Molock-Session: {}\r\n",
            sanitize_header_value(tok)
        ));
    }
    req.push_str("\r\n");

    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| RunnerError::ServiceFailed("timed out sending loopback GET".into()))?
        .map_err(|e| RunnerError::ServiceFailed(format!("failed writing loopback GET: {e}")))?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let read_res = tokio::time::timeout(timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| RunnerError::ServiceFailed("timed out reading loopback response".into()))?
            .map_err(|e| {
                RunnerError::ServiceFailed(format!("failed reading loopback response: {e}"))
            })?;
        if read_res == 0 {
            break;
        }
        if exceeds_http_cap(buf.len(), read_res) {
            return Err(RunnerError::ServiceFailed(
                "loopback HTTP response exceeded 64 KiB cap".into(),
            ));
        }
        buf.extend_from_slice(chunk.get(..read_res).unwrap_or_default());
    }
    parse_http_response(&buf).map_err(|e| RunnerError::ServiceFailed(e.to_string()))
}

/// Embedded loopback HTTP/SSE/fault-injection server compatible with `molock` contracts.
pub struct EmbeddedMolockServer {
    port: u16,
    session_token: Option<String>,
    shutdown_tx: watch::Sender<bool>,
    #[cfg(test)]
    graceful_exit: Arc<std::sync::atomic::AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl EmbeddedMolockServer {
    /// Starts an embedded `molock` server bound to `127.0.0.1:0` with the default concurrency cap.
    pub async fn start(
        config: MolockConfig,
        session_token: Option<String>,
    ) -> Result<Self, RunnerError> {
        Self::start_with_max_connections(config, session_token, MAX_MOLOCK_CONCURRENT_CONNECTIONS)
            .await
    }

    /// Starts an embedded `molock` server bound to `127.0.0.1:0` capping concurrent connections.
    pub(crate) async fn start_with_max_connections(
        config: MolockConfig,
        session_token: Option<String>,
        max_connections: usize,
    ) -> Result<Self, RunnerError> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            RunnerError::ServiceFailed(format!("failed to bind molock server: {e}"))
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| RunnerError::ServiceFailed(format!("failed to read molock port: {e}")))?
            .port();
        let route_count = config.routes.len();
        let routes = Arc::new(config.routes);
        let counts = Arc::new(Mutex::new(vec![0usize; route_count]));
        let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(max_connections.max(1)));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        #[cfg(test)]
        let graceful_exit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[cfg(test)]
        let graceful_rx = Arc::clone(&graceful_exit);
        let session_for_loop = session_token.clone();

        let task = tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    #[cfg(test)]
                    graceful_rx.store(true, std::sync::atomic::Ordering::Release);
                    break;
                }
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_ok() {
                            #[cfg(test)]
                            graceful_rx.store(true, std::sync::atomic::Ordering::Release);
                        }
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let r = Arc::clone(&routes);
                        let c = Arc::clone(&counts);
                        let s = session_for_loop.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, r, c, s).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            port,
            session_token,
            shutdown_tx,
            #[cfg(test)]
            graceful_exit,
            task: Some(task),
        })
    }

    /// Returns the ephemeral loopback port allocated to this server.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Calls `/__molock/requests/verify` and fails if any `expect_calls` contract was violated.
    pub async fn verify(&self) -> Result<(), RunnerError> {
        let resp = http_get_loopback(
            self.port,
            "/__molock/requests/verify",
            self.session_token.as_deref(),
            Duration::from_secs(2),
        )
        .await?;
        if resp.status == 200 {
            Ok(())
        } else {
            Err(RunnerError::ServiceVerificationFailed(resp.body))
        }
    }

    /// Stops the accept loop gracefully and waits for task termination.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for EmbeddedMolockServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod issue_453_molock_drop_tests {
    use super::*;

    #[tokio::test]
    async fn issue_453_embedded_molock_drop_aborts_accept_task_and_closes_port() {
        let srv = EmbeddedMolockServer::start(MolockConfig::default(), None)
            .await
            .unwrap();
        let port = srv.port();
        assert_eq!(
            http_get_loopback(port, "/__molock/health", None, Duration::from_secs(2))
                .await
                .unwrap()
                .status,
            200
        );
        drop(srv);
        let mut closed = false;
        for _ in 0..40 {
            if std::net::TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(25),
            )
            .is_err()
            {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(closed, "molock listener port must close promptly on Drop");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_defaults_caps_headers_and_delay_helper() {
        assert_eq!(MAX_MOLOCK_HTTP_BYTES, 65_536);
        let default_route: MolockRoute =
            serde_json::from_str(r#"{"method":"GET","path":"/d"}"#).unwrap();
        assert_eq!(default_route.status, 200);
        assert_eq!(default_route.content_type, "application/json");

        assert!(!exceeds_http_cap(MAX_MOLOCK_HTTP_BYTES, 0));
        assert!(!exceeds_http_cap(MAX_MOLOCK_HTTP_BYTES - 1, 1));
        assert!(exceeds_http_cap(MAX_MOLOCK_HTTP_BYTES, 1));
        assert!(!exceeds_http_cap(0, MAX_MOLOCK_HTTP_BYTES));
        assert!(exceeds_http_cap(0, MAX_MOLOCK_HTTP_BYTES + 1));
        assert!(!exceeds_http_cap(100, 100));

        assert_eq!(nonzero_delay(0), None);
        assert_eq!(nonzero_delay(10), Some(Duration::from_millis(10)));
        assert_eq!(
            nonzero_delay(99_999),
            Some(Duration::from_millis(MAX_MOLOCK_DELAY_MS))
        );

        let exact_req_prefix = b"GET / HTTP/1.1\r\n\r\n";
        let mut exact_req = exact_req_prefix.to_vec();
        exact_req.resize(MAX_MOLOCK_HTTP_BYTES, b'x');
        assert!(parse_http_request(&exact_req).is_ok());

        let exact_resp_prefix = b"HTTP/1.1 200 OK\r\n\r\n";
        let mut exact_resp = exact_resp_prefix.to_vec();
        exact_resp.resize(MAX_MOLOCK_HTTP_BYTES, b'y');
        assert!(parse_http_response(&exact_resp).is_ok());
        exact_resp.push(b'z');
        assert!(parse_http_response(&exact_resp).is_err());
    }

    #[test]
    fn parses_http_requests_responses_and_formats_sse_and_verify() {
        let raw_req = b"POST /v1/charges?dry=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Molock-Session: s1\r\n\r\n{\"a\":1}";
        let req = parse_http_request(raw_req).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/v1/charges");
        assert_eq!(
            req.headers.get(MOLOCK_SESSION_HEADER).map(String::as_str),
            Some("s1")
        );
        assert_eq!(req.body, br#"{"a":1}"#);

        assert!(parse_http_request(&vec![b'a'; MAX_MOLOCK_HTTP_BYTES + 1]).is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/2.0\r\n\r\n").is_err());

        let resp_bytes = format_http_response(
            201,
            "text/plain\r\nX-Evil: 1",
            &BTreeMap::from([
                ("".into(), "drop-empty-key".into()),
                ("X-Ok".into(), "val\r\nInjected: 2".into()),
                ("Content-Length".into(), "999".into()),
                ("Content-Type".into(), "bad".into()),
                ("Connection".into(), "keep-alive".into()),
            ]),
            b"ok",
        );
        let resp_str = String::from_utf8(resp_bytes.clone()).unwrap();
        assert!(resp_str.contains("HTTP/1.1 201 Created\r\n"));
        assert!(resp_str.contains("Content-Type: text/plainX-Evil: 1\r\n"));
        assert!(resp_str.contains("Content-Length: 2\r\n"));
        assert!(resp_str.contains("X-Ok: valInjected: 2\r\n"));
        assert!(!resp_str.contains("Content-Length: 999"));
        assert!(!resp_str.contains("Content-Type: bad"));
        assert!(!resp_str.contains("keep-alive"));
        assert!(!resp_str.contains("drop-empty-key"));
        let parsed = parse_http_response(&resp_bytes).unwrap();
        assert_eq!(parsed.status, 201);
        assert_eq!(parsed.body, "ok");

        assert!(parse_http_response(b"HTTP/2.0 200 OK\r\n\r\n").is_err());
        assert!(parse_http_response(b"HTTP/1.1 nope OK\r\n\r\n").is_err());

        assert_eq!(
            format_sse_body(&["one".into(), "two\nthree".into()]),
            "data: one\n\ndata: twothree\n\n"
        );
        assert_eq!(clamped_delay_ms(50), 50);
        assert_eq!(clamped_delay_ms(99_999), MAX_MOLOCK_DELAY_MS);
        assert!(check_session_header(None, &BTreeMap::new()));
        assert!(!check_session_header(Some("tok"), &BTreeMap::new()));
        assert!(check_session_header(
            Some("tok"),
            &BTreeMap::from([(MOLOCK_SESSION_HEADER.into(), "tok".into())])
        ));

        let routes = vec![
            MolockRoute {
                method: "POST".into(),
                path: "/charge".into(),
                status: 200,
                body: "{}".into(),
                content_type: default_content_type(),
                headers: BTreeMap::new(),
                delay_ms: 0,
                fault: None,
                sse_events: vec![],
                expect_calls: Some(1),
            },
            MolockRoute {
                method: "GET".into(),
                path: "/events".into(),
                status: 200,
                body: String::new(),
                content_type: default_content_type(),
                headers: BTreeMap::new(),
                delay_ms: 0,
                fault: None,
                sse_events: vec!["hi".into()],
                expect_calls: None,
            },
        ];
        assert!(route_matches(&routes[0], "post", "/charge"));
        assert!(!route_matches(&routes[0], "get", "/charge"));
        assert!(!route_matches(&routes[0], "post", "/other"));
        assert!(evaluate_molock_verify(&routes, &[1, 9]).is_ok());
        assert!(
            evaluate_molock_verify(&routes, &[0, 0])
                .unwrap_err()
                .contains("expected 1 call(s), got 0")
        );
    }

    #[tokio::test]
    async fn embedded_molock_handles_session_isolation_verify_sse_and_reset_fault() {
        let cfg = MolockConfig {
            routes: vec![
                MolockRoute {
                    method: "GET".into(),
                    path: "/item".into(),
                    status: 200,
                    body: "{\"ok\":true}".into(),
                    content_type: "application/json".into(),
                    headers: BTreeMap::new(),
                    delay_ms: 10,
                    fault: None,
                    sse_events: vec![],
                    expect_calls: Some(1),
                },
                MolockRoute {
                    method: "GET".into(),
                    path: "/stream".into(),
                    status: 200,
                    body: String::new(),
                    content_type: "text/event-stream".into(),
                    headers: BTreeMap::new(),
                    delay_ms: 0,
                    fault: None,
                    sse_events: vec!["chunk-1".into()],
                    expect_calls: None,
                },
                MolockRoute {
                    method: "GET".into(),
                    path: "/reset".into(),
                    status: 200,
                    body: String::new(),
                    content_type: "text/plain".into(),
                    headers: BTreeMap::new(),
                    delay_ms: 0,
                    fault: Some("reset".into()),
                    sse_events: vec![],
                    expect_calls: None,
                },
            ],
        };
        let srv = EmbeddedMolockServer::start(cfg, Some("sec-1".into()))
            .await
            .unwrap();
        let port = srv.port();

        let health = http_get_loopback(port, "/__molock/health", None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(health.status, 200);

        let denied = http_get_loopback(port, "/item", None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(denied.status, 403);

        // Expect failure before `/item` is called.
        assert!(matches!(
            srv.verify().await,
            Err(RunnerError::ServiceVerificationFailed(_))
        ));

        let ok = http_get_loopback(port, "/item", Some("sec-1"), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, "{\"ok\":true}");
        assert!(srv.verify().await.is_ok());

        let sse = http_get_loopback(port, "/stream", Some("sec-1"), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(sse.status, 200);
        assert_eq!(sse.body, "data: chunk-1\n\n");

        let miss = http_get_loopback(port, "/missing", Some("sec-1"), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(miss.status, 404);

        let reset_res =
            http_get_loopback(port, "/reset", Some("sec-1"), Duration::from_secs(2)).await;
        assert!(reset_res.is_err());

        let graceful = Arc::clone(&srv.graceful_exit);
        srv.shutdown().await;
        assert!(graceful.load(std::sync::atomic::Ordering::Acquire));
    }

    #[test]
    fn reason_phrase_covers_every_status_arm() {
        for (status, phrase) in [
            (200, "OK"),
            (201, "Created"),
            (204, "No Content"),
            (400, "Bad Request"),
            (403, "Forbidden"),
            (404, "Not Found"),
            (409, "Conflict"),
            (500, "Internal Server Error"),
            (503, "Service Unavailable"),
            (418, "Status"),
        ] {
            assert_eq!(reason_phrase(status), phrase);
        }
    }

    #[tokio::test]
    async fn read_http_request_handles_content_length_and_oversized_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let client = tokio::spawn(async move {
            let mut s1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let body = r#"{"hello":"world"}"#;
            let req = format!(
                "POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s1.write_all(req.as_bytes()).await.unwrap();

            let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let huge = format!(
                "POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
                MAX_MOLOCK_HTTP_BYTES + 1
            );
            s2.write_all(huge.as_bytes()).await.unwrap();

            let mut s3 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let prefix = "POST /exact HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: ";
            let body_len = MAX_MOLOCK_HTTP_BYTES - (prefix.len() + 5 + 4);
            let exact = format!("{prefix}{body_len:05}\r\n\r\n{}", "a".repeat(body_len));
            assert_eq!(exact.len(), MAX_MOLOCK_HTTP_BYTES);
            s3.write_all(exact.as_bytes()).await.unwrap();
        });

        let (mut srv1, _) = listener.accept().await.unwrap();
        let parsed = read_http_request(&mut srv1).await.unwrap();
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.path, "/ingest");
        assert_eq!(parsed.body, br#"{"hello":"world"}"#);

        let (mut srv2, _) = listener.accept().await.unwrap();
        assert!(read_http_request(&mut srv2).await.is_err());

        let (mut srv3, _) = listener.accept().await.unwrap();
        let exact_parsed = read_http_request(&mut srv3).await.unwrap();
        assert_eq!(exact_parsed.path, "/exact");
        client.await.unwrap();
    }

    #[tokio::test]
    async fn dropping_embedded_molock_without_shutdown_closes_listener() {
        let srv = EmbeddedMolockServer::start(MolockConfig::default(), None)
            .await
            .unwrap();
        let port = srv.port();
        assert_eq!(
            http_get_loopback(port, "/__molock/health", None, Duration::from_secs(2))
                .await
                .unwrap()
                .status,
            200
        );
        drop(srv);
        // Yield briefly so aborted accept task releases socket.
        let mut closed = false;
        for _ in 0..40 {
            if std::net::TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(50),
            )
            .is_err()
            {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(closed, "embedded molock listener leaked after drop");
    }

    #[tokio::test]
    async fn issue_403_embedded_molock_caps_concurrent_connections() {
        let cfg = MolockConfig {
            routes: vec![MolockRoute {
                method: "GET".into(),
                path: "/slow".into(),
                status: 200,
                body: "ok".into(),
                content_type: "text/plain".into(),
                headers: BTreeMap::new(),
                delay_ms: 400,
                fault: None,
                sse_events: vec![],
                expect_calls: None,
            }],
        };
        let srv = EmbeddedMolockServer::start_with_max_connections(cfg, None, 2)
            .await
            .unwrap();
        let port = srv.port();

        let h1 = tokio::spawn(async move {
            http_get_loopback(port, "/slow", None, Duration::from_secs(2)).await
        });
        let h2 = tokio::spawn(async move {
            http_get_loopback(port, "/slow", None, Duration::from_secs(2)).await
        });
        // Give the two slow requests time to acquire both permits.
        tokio::time::sleep(Duration::from_millis(80)).await;
        // A 3rd concurrent request must be dropped immediately without blocking.
        let overflow_res = http_get_loopback(port, "/slow", None, Duration::from_millis(300)).await;
        assert!(
            overflow_res.is_err(),
            "expected 3rd concurrent connection to be rejected while saturated, got {overflow_res:?}"
        );

        assert_eq!(h1.await.unwrap().unwrap().status, 200);
        assert_eq!(h2.await.unwrap().unwrap().status, 200);

        // Once permits are released, subsequent requests succeed cleanly.
        assert_eq!(
            http_get_loopback(port, "/slow", None, Duration::from_secs(2))
                .await
                .unwrap()
                .status,
            200
        );
        srv.shutdown().await;
    }
}
