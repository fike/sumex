// SPDX-License-Identifier: Apache-2.0

//! Opt-in `sccache` compiler cache integration with Landlock read-only enforcement for
//! untrusted / `HIGH`-risk runs and per-step isolated Unix domain sockets.

use super::StepDispatchContext;
use super::sandbox::landlock::is_safe_landlock_derived_path;
use super::sandbox::{KernelIsolationMode, KernelSandboxConfig, PreparedStepSandbox};
use crate::RunnerError;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::{IsolationTier, Stage, StepSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::{Semaphore, watch};
use tracing::{debug, warn};

const SCCACHE_IDLE_TIMEOUT_SECS: &str = "0";
const SCCACHE_START_TIMEOUT: Duration = Duration::from_secs(2);
const SCCACHE_START_POLL: Duration = Duration::from_millis(10);
const SCCACHE_STATS_TIMEOUT: Duration = Duration::from_secs(2);
const SCCACHE_STOP_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;
const MAX_WEBDAV_PROXY_HEAD_BYTES: usize = 64 * 1024;
const MAX_WEBDAV_PROXY_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_WEBDAV_PROXY_CONCURRENT_CONNECTIONS: usize = 64;
const WEBDAV_PROXY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const WEBDAV_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WEBDAV_PROXY_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Remote WebDAV storage backend configuration for `sccache`.
/// `Debug` redacts `bearer_token` so credentials never leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct SccacheRemoteConfig {
    pub endpoint: String,
    pub bearer_token: Option<String>,
    pub key_prefix: Option<String>,
}

impl std::fmt::Debug for SccacheRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SccacheRemoteConfig")
            .field("endpoint", &self.endpoint)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("key_prefix", &self.key_prefix)
            .finish()
    }
}

/// Configuration for worker-managed `sccache` compiler caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SccacheConfig {
    pub binary: PathBuf,
    pub cache_dir: Option<PathBuf>,
    pub max_size: String,
    pub force_read_only: bool,
    pub remote: Option<SccacheRemoteConfig>,
    pub persistent_daemon: bool,
}

const MAX_SCCACHE_KEY_PREFIX_BYTES: usize = 128;

/// Validates a remote WebDAV endpoint URL for `sccache` and normalizes a trailing `/`.
pub fn validate_sccache_remote_endpoint(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err("remote sccache endpoint must not contain control characters".into());
    }
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("remote sccache endpoint must not contain whitespace".into());
    }
    let (scheme, rest) = if let Some(r) = trimmed
        .get(..7)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .and_then(|_| trimmed.get(7..))
    {
        ("http", r)
    } else if let Some(r) = trimmed
        .get(..8)
        .filter(|s| s.eq_ignore_ascii_case("https://"))
        .and_then(|_| trimmed.get(8..))
    {
        ("https", r)
    } else {
        return Err("remote sccache endpoint must use http:// or https://".into());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (
            rest.get(..idx).unwrap_or(""),
            rest.get(idx..).unwrap_or("/"),
        ),
        None => (rest, "/"),
    };
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err("remote sccache endpoint has unclosed IPv6 host bracket".into());
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("remote sccache endpoint has invalid IPv6 host".into());
        }
        if tail.is_empty() {
            (ipv6, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (ipv6, Some(p))
        } else {
            return Err("remote sccache endpoint has invalid characters after IPv6 bracket".into());
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err("remote sccache endpoint has invalid host".into());
    }
    if let Some(port_str) = port_opt {
        let Ok(port) = port_str.parse::<u16>() else {
            return Err("remote sccache endpoint has invalid port".into());
        };
        if port == 0 {
            return Err("remote sccache endpoint port must be between 1 and 65535".into());
        }
    }
    let trimmed_path = path.trim_matches('/');
    if !trimmed_path.is_empty() && !sumex_core::is_valid_compiler_cache_key(trimmed_path) {
        return Err("remote sccache endpoint path contains invalid segments".into());
    }
    let normalized_path = if trimmed_path.is_empty() {
        String::new()
    } else {
        format!("/{trimmed_path}")
    };
    Ok(format!("{scheme}://{authority}{normalized_path}"))
}

/// Validates an optional `SCCACHE_WEBDAV_KEY_PREFIX` value.
pub fn validate_sccache_key_prefix(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SCCACHE_KEY_PREFIX_BYTES
        || !sumex_core::is_valid_compiler_cache_key(trimmed)
    {
        return Err(format!(
            "remote sccache key prefix must be 1..={MAX_SCCACHE_KEY_PREFIX_BYTES} bytes of safe relative path segments"
        ));
    }
    Ok(trimmed.to_string())
}

/// Returns `true` iff `raw` is safe to pass as a Bearer token in `SCCACHE_WEBDAV_TOKEN`.
pub fn is_valid_sccache_bearer_token(raw: &str) -> bool {
    !raw.trim().is_empty() && !raw.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
}

/// Aggregated `sccache` hit/miss counters collected after a step finishes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SccacheStats {
    pub hits: u64,
    pub misses: u64,
}

/// Validates an `SCCACHE_CACHE_SIZE` value (e.g. `"10G"`, `"512MiB"`, `"1024K"`).
pub fn is_valid_sccache_max_size(raw: &str) -> bool {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let trimmed = raw.trim();
    let digit_end = trimmed
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if digit_end == 0 {
        return false;
    }
    let digits = trimmed.get(..digit_end).unwrap_or("");
    let suffix = trimmed.get(digit_end..).unwrap_or("").to_ascii_lowercase();
    let positive = digits.parse::<u128>().ok().is_some_and(|n| n > 0);
    if !positive {
        return false;
    }
    matches!(
        suffix.as_str(),
        "" | "k" | "m" | "g" | "t" | "kb" | "mb" | "gb" | "tb" | "kib" | "mib" | "gib" | "tib"
    )
}

/// Resolves the configured `sccache` binary path directly or via `PATH`.
pub fn resolve_sccache_binary(configured: &Path, path_env: Option<&str>) -> Option<PathBuf> {
    if configured.as_os_str().is_empty() {
        return None;
    }
    let has_dir_sep = configured.components().count() > 1;
    if has_dir_sep {
        return configured.is_file().then(|| configured.to_path_buf());
    }
    let search_path = path_env?;
    for dir in std::env::split_paths(search_path) {
        let candidate = dir.join(configured);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Fail-closed policy: returns `true` when `sccache` must run in strict `READ_ONLY` mode.
pub fn resolve_sccache_read_only(
    cfg: &SccacheConfig,
    step: &StepSpec,
    ctx: &StepDispatchContext,
) -> bool {
    cfg.force_read_only
        || !ctx.allow_compiler_cache_write
        || ctx.require_ephemeral_vm
        || ctx.risk_level.eq_ignore_ascii_case("HIGH")
        || step.isolation == IsolationTier::EphemeralVm
        || step.stage == Stage::Release
}

fn extract_stat_total(val: &serde_json::Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    let counts = val.get("counts")?.as_object()?;
    let mut total = 0u64;
    for v in counts.values() {
        total = total.saturating_add(v.as_u64()?);
    }
    Some(total)
}

/// Parses `sccache --show-stats --stats-format=json` output into aggregate hit/miss counts.
pub fn parse_sccache_stats_json(raw: &[u8]) -> Option<SccacheStats> {
    let doc: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let hits = extract_stat_total(doc.pointer("/stats/cache_hits")?)?;
    let misses = extract_stat_total(doc.pointer("/stats/cache_misses")?)?;
    Some(SccacheStats { hits, misses })
}

/// Derives a repo-scoped `SCCACHE_WEBDAV_KEY_PREFIX` bounded to `MAX_SCCACHE_KEY_PREFIX_BYTES`.
pub(crate) fn derive_scoped_sccache_key_prefix(
    base_prefix: Option<&str>,
    repo_id: &str,
) -> Result<Option<String>, String> {
    let base = match base_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => Some(validate_sccache_key_prefix(p)?),
        None => None,
    };
    let trimmed_repo = repo_id.trim();
    if trimmed_repo.is_empty() {
        return Ok(base);
    }
    let scope = crate::cargo_slots::derive_repo_scope_for_id(trimmed_repo);
    let combined = match base {
        Some(p) => format!("{p}/{scope}"),
        None => scope,
    };
    validate_sccache_key_prefix(&combined).map(Some)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_proxy_nonce_hex() -> Result<String, RunnerError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| {
        RunnerError::Sandbox(format!(
            "CSPRNG failed generating sccache proxy nonce: {err}"
        ))
    })?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn is_valid_proxy_rel_path(rest: &str, allow_empty: bool) -> bool {
    if rest.is_empty() {
        return allow_empty;
    }
    if rest.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return false;
    }
    sumex_core::is_valid_compiler_cache_key(rest)
}

struct WebDavProxyState {
    client: reqwest::Client,
    upstream_endpoint: String,
    bearer_token: Option<String>,
    scoped_key_prefix: Option<String>,
    session_nonce: String,
    read_only: bool,
}

/// Host-side loopback HTTP/1.1 WebDAV proxy so `SCCACHE_WEBDAV_TOKEN` never enters the
/// `sccache` daemon process environment, `read_only` is enforced server-side, and keys are
/// automatically isolated per `repo_id` trust domain.
pub(crate) struct SccacheWebDavProxy {
    port: u16,
    session_nonce: String,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl SccacheWebDavProxy {
    pub(crate) async fn start(
        remote: &SccacheRemoteConfig,
        read_only: bool,
        repo_id: &str,
    ) -> Result<Self, String> {
        let upstream_endpoint = validate_sccache_remote_endpoint(&remote.endpoint)?;
        let scoped_key_prefix =
            derive_scoped_sccache_key_prefix(remote.key_prefix.as_deref(), repo_id)?;
        let bearer_token = match remote.bearer_token.as_deref() {
            Some(tok) if !is_valid_sccache_bearer_token(tok) => {
                return Err("rejected invalid remote sccache bearer token".to_string());
            }
            Some(tok) => Some(tok.to_string()),
            None => None,
        };
        let session_nonce = generate_proxy_nonce_hex().map_err(|e| e.to_string())?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(WEBDAV_PROXY_CONNECT_TIMEOUT)
            .timeout(WEBDAV_PROXY_REQUEST_TIMEOUT)
            .build()
            .map_err(|e| format!("failed building sccache WebDAV proxy client: {e}"))?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("failed binding sccache WebDAV proxy: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("failed reading sccache WebDAV proxy port: {e}"))?
            .port();
        let state = Arc::new(WebDavProxyState {
            client,
            upstream_endpoint,
            bearer_token,
            scoped_key_prefix,
            session_nonce: session_nonce.clone(),
            read_only,
        });
        let sem = Arc::new(Semaphore::new(MAX_WEBDAV_PROXY_CONCURRENT_CONNECTIONS));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_webdav_proxy_connection(stream, st).await;
                        });
                    }
                }
            }
        });
        Ok(Self {
            port,
            session_nonce,
            shutdown_tx,
            task: Some(task),
        })
    }

    pub(crate) fn local_endpoint(&self) -> String {
        format!("http://127.0.0.1:{}/{}", self.port, self.session_nonce)
    }

    #[cfg(test)]
    pub(crate) fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for SccacheWebDavProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn write_proxy_simple_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    if !body.is_empty() {
        let _ = stream.write_all(body).await;
    }
    let _ = stream.flush().await;
}

async fn read_chunked_body_capped(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    let mut cursor = 0usize;
    loop {
        let line_end = loop {
            if let Some(pos) = buf
                .get(cursor..)
                .and_then(|s| s.windows(2).position(|w| w == b"\r\n"))
            {
                break cursor + pos;
            }
            if buf.len().saturating_sub(cursor) > 128 {
                return Err("chunk header too large");
            }
            let n = tokio::time::timeout(WEBDAV_PROXY_READ_TIMEOUT, stream.read(&mut scratch))
                .await
                .map_err(|_| "chunk timeout")?
                .map_err(|_| "chunk read error")?;
            if n == 0 {
                return Err("unexpected EOF reading chunk size");
            }
            if let Some(slice) = scratch.get(..n) {
                buf.extend_from_slice(slice);
            }
        };
        let size_line = std::str::from_utf8(buf.get(cursor..line_end).unwrap_or(&[]))
            .map_err(|_| "invalid chunk size")?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex_size, 16).map_err(|_| "invalid hex chunk size")?;
        cursor = line_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err("body too large");
        }
        let needed = cursor.saturating_add(chunk_len).saturating_add(2);
        while buf.len() < needed {
            let n = tokio::time::timeout(WEBDAV_PROXY_READ_TIMEOUT, stream.read(&mut scratch))
                .await
                .map_err(|_| "chunk timeout")?
                .map_err(|_| "chunk read error")?;
            if n == 0 {
                return Err("unexpected EOF reading chunk payload");
            }
            if let Some(slice) = scratch.get(..n) {
                buf.extend_from_slice(slice);
            }
        }
        if let Some(data) = buf.get(cursor..cursor + chunk_len) {
            out.extend_from_slice(data);
        }
        cursor += chunk_len + 2;
        if cursor > 65_536 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }
}

async fn handle_webdav_proxy_connection(mut stream: TcpStream, state: Arc<WebDavProxyState>) {
    let mut raw = Vec::with_capacity(4096);
    let mut scratch = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_WEBDAV_PROXY_HEAD_BYTES {
            write_proxy_simple_response(&mut stream, 431, "Header Too Large", b"").await;
            return;
        }
        let Ok(Ok(n)) =
            tokio::time::timeout(WEBDAV_PROXY_READ_TIMEOUT, stream.read(&mut scratch)).await
        else {
            return;
        };
        if n == 0 {
            return;
        }
        if let Some(slice) = scratch.get(..n) {
            raw.extend_from_slice(slice);
        }
    };
    let head_bytes = raw.get(..header_end).unwrap_or(&[]);
    let Ok(head_text) = std::str::from_utf8(head_bytes) else {
        write_proxy_simple_response(&mut stream, 400, "Bad Request", b"").await;
        return;
    };
    let mut lines = head_text.split("\r\n");
    let Some(req_line) = lines.next() else {
        write_proxy_simple_response(&mut stream, 400, "Bad Request", b"").await;
        return;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method_raw), Some(target_raw), Some(_version)) =
        (parts.next(), parts.next(), parts.next())
    else {
        write_proxy_simple_response(&mut stream, 400, "Bad Request", b"").await;
        return;
    };
    let method = method_raw.to_ascii_uppercase();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut req_content_type: Option<String> = None;
    let mut req_depth: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            match k_lower.as_str() {
                "content-length" => {
                    let Ok(n) = v_trim.parse::<usize>() else {
                        write_proxy_simple_response(&mut stream, 400, "Bad Request", b"").await;
                        return;
                    };
                    if n > MAX_WEBDAV_PROXY_BODY_BYTES {
                        write_proxy_simple_response(&mut stream, 413, "Payload Too Large", b"")
                            .await;
                        return;
                    }
                    content_length = Some(n);
                }
                "transfer-encoding" if v_trim.to_ascii_lowercase().contains("chunked") => {
                    is_chunked = true;
                }
                "content-type" => req_content_type = Some(v_trim.to_string()),
                "depth" => req_depth = Some(v_trim.to_string()),
                _ => {}
            }
        }
    }

    let path_only = target_raw
        .split_once('?')
        .map_or(target_raw, |(p, _)| p)
        .trim_start_matches('/');
    let (nonce, rel_path) = match path_only.split_once('/') {
        Some((n, r)) => (n, r.trim_end_matches('/')),
        None => (path_only, ""),
    };
    if !ct_eq(nonce.as_bytes(), state.session_nonce.as_bytes()) {
        write_proxy_simple_response(&mut stream, 403, "Forbidden", b"invalid session").await;
        return;
    }
    let is_write_method = matches!(
        method.as_str(),
        "PUT" | "MKCOL" | "DELETE" | "MOVE" | "COPY" | "PROPPATCH" | "LOCK" | "UNLOCK"
    );
    if state.read_only && is_write_method {
        write_proxy_simple_response(&mut stream, 403, "Forbidden", b"read-only cache").await;
        return;
    }
    let allow_empty_rel = matches!(method.as_str(), "PROPFIND" | "MKCOL");
    if !is_valid_proxy_rel_path(rel_path, allow_empty_rel) {
        write_proxy_simple_response(&mut stream, 400, "Bad Request", b"invalid cache path").await;
        return;
    }
    let Ok(req_method) = reqwest::Method::from_bytes(method.as_bytes()) else {
        write_proxy_simple_response(&mut stream, 405, "Method Not Allowed", b"").await;
        return;
    };
    if !matches!(
        method.as_str(),
        "GET" | "HEAD" | "PROPFIND" | "PUT" | "MKCOL"
    ) {
        write_proxy_simple_response(&mut stream, 405, "Method Not Allowed", b"").await;
        return;
    }

    let rel_path = rel_path.to_string();
    let mut body_buf = raw.split_off((header_end + 4).min(raw.len()));
    let body = if is_chunked {
        match read_chunked_body_capped(&mut stream, &mut body_buf, MAX_WEBDAV_PROXY_BODY_BYTES)
            .await
        {
            Ok(b) => b,
            Err("body too large") => {
                write_proxy_simple_response(&mut stream, 413, "Payload Too Large", b"").await;
                return;
            }
            Err(_) => {
                write_proxy_simple_response(&mut stream, 400, "Bad Request", b"").await;
                return;
            }
        }
    } else if let Some(expected_len) = content_length {
        while body_buf.len() < expected_len {
            let Ok(Ok(n)) =
                tokio::time::timeout(WEBDAV_PROXY_READ_TIMEOUT, stream.read(&mut scratch)).await
            else {
                return;
            };
            if n == 0 {
                write_proxy_simple_response(&mut stream, 400, "Bad Request", b"").await;
                return;
            }
            let take = n.min(expected_len.saturating_sub(body_buf.len()));
            if let Some(slice) = scratch.get(..take) {
                body_buf.extend_from_slice(slice);
            }
        }
        body_buf.truncate(expected_len);
        body_buf
    } else {
        Vec::new()
    };

    let mut upstream_url = state.upstream_endpoint.trim_end_matches('/').to_string();
    if let Some(ref prefix) = state.scoped_key_prefix {
        upstream_url.push('/');
        upstream_url.push_str(prefix);
    }
    if !rel_path.is_empty() {
        upstream_url.push('/');
        upstream_url.push_str(&rel_path);
    }

    let mut req = state.client.request(req_method, &upstream_url);
    if let Some(ref tok) = state.bearer_token {
        req = req.bearer_auth(tok);
    }
    if let Some(ct) = req_content_type {
        req = req.header("Content-Type", ct);
    }
    if let Some(depth) = req_depth {
        req = req.header("Depth", depth);
    }
    if !body.is_empty() {
        req = req.body(body);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(_) => {
            write_proxy_simple_response(&mut stream, 502, "Bad Gateway", b"").await;
            return;
        }
    };
    let status = resp.status();
    let resp_ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let resp_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let resp_cl = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut resp_body = Vec::new();
    if method != "HEAD" {
        if let Some(cl) = resp_cl.as_deref().and_then(|s| s.parse::<usize>().ok())
            && cl > MAX_WEBDAV_PROXY_BODY_BYTES
        {
            write_proxy_simple_response(&mut stream, 502, "Bad Gateway", b"").await;
            return;
        }
        let Ok(bytes) = resp.bytes().await else {
            write_proxy_simple_response(&mut stream, 502, "Bad Gateway", b"").await;
            return;
        };
        if bytes.len() > MAX_WEBDAV_PROXY_BODY_BYTES {
            write_proxy_simple_response(&mut stream, 502, "Bad Gateway", b"").await;
            return;
        }
        resp_body = bytes.to_vec();
    }
    let mut head_out = format!(
        "HTTP/1.1 {} {}\r\nConnection: close\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("OK")
    );
    if let Some(ct) = resp_ct {
        head_out.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(etag) = resp_etag {
        head_out.push_str(&format!("ETag: {etag}\r\n"));
    }
    if method == "HEAD" {
        if let Some(cl) = resp_cl {
            head_out.push_str(&format!("Content-Length: {cl}\r\n"));
        }
    } else {
        head_out.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
    }
    head_out.push_str("\r\n");
    let _ = stream.write_all(head_out.as_bytes()).await;
    if !resp_body.is_empty() {
        let _ = stream.write_all(&resp_body).await;
    }
    let _ = stream.flush().await;
}

fn resolve_local_cache_dir(cfg: &SccacheConfig, read_only: bool, repo_id: &str) -> Option<PathBuf> {
    let base_cache_dir = cfg.cache_dir.as_ref()?;
    if !is_safe_landlock_derived_path(base_cache_dir) {
        warn!(
            cache_dir = %base_cache_dir.display(),
            "rejected unsafe sccache cache directory"
        );
        return None;
    }
    let trimmed_repo = repo_id.trim();
    let cache_dir = if trimmed_repo.is_empty() {
        base_cache_dir.clone()
    } else {
        base_cache_dir.join(crate::cargo_slots::derive_repo_scope_for_id(trimmed_repo))
    };
    if !read_only {
        if let Err(err) = std::fs::create_dir_all(&cache_dir) {
            warn!(
                cache_dir = %cache_dir.display(),
                error = %err,
                "failed creating sccache cache directory; proceeding without sccache"
            );
            return None;
        }
    } else if !cache_dir.is_dir() {
        debug!(
            cache_dir = %cache_dir.display(),
            "read-only sccache cache directory absent; skipping wrapper"
        );
        return None;
    }
    let canon_dir = std::fs::canonicalize(&cache_dir).ok()?;
    if !is_safe_landlock_derived_path(&canon_dir) {
        warn!(
            cache_dir = %canon_dir.display(),
            "rejected unsafe canonical sccache cache directory"
        );
        return None;
    }
    Some(canon_dir)
}

#[cfg(test)]
fn populate_sccache_backend_env(
    cfg: &SccacheConfig,
    read_only: bool,
    target_env: &mut BTreeMap<String, String>,
) -> Option<bool> {
    let rw_mode = if read_only { "READ_ONLY" } else { "READ_WRITE" };
    if let Some(ref remote) = cfg.remote {
        let endpoint = match validate_sccache_remote_endpoint(&remote.endpoint) {
            Ok(ep) => ep,
            Err(err) => {
                warn!(error = %err, "rejected invalid remote sccache endpoint");
                return None;
            }
        };
        target_env.insert("SCCACHE_WEBDAV_ENDPOINT".to_string(), endpoint);
        target_env.insert("SCCACHE_WEBDAV_RW_MODE".to_string(), rw_mode.to_string());
        target_env.insert(
            "SCCACHE_WEBDAV_DISABLE_CREATE_DIR".to_string(),
            "true".to_string(),
        );
        if let Some(ref prefix) = remote.key_prefix {
            match validate_sccache_key_prefix(prefix) {
                Ok(valid_prefix) => {
                    target_env.insert("SCCACHE_WEBDAV_KEY_PREFIX".to_string(), valid_prefix);
                }
                Err(err) => {
                    warn!(error = %err, "rejected invalid remote sccache key prefix");
                    return None;
                }
            }
        }
        return Some(false);
    }
    let canon_dir = resolve_local_cache_dir(cfg, read_only, "")?;
    target_env.insert(
        "SCCACHE_DIR".to_string(),
        canon_dir.to_string_lossy().into_owned(),
    );
    target_env.insert("SCCACHE_LOCAL_RW_MODE".to_string(), rw_mode.to_string());
    if !read_only && is_valid_sccache_max_size(&cfg.max_size) {
        target_env.insert(
            "SCCACHE_CACHE_SIZE".to_string(),
            cfg.max_size.trim().to_string(),
        );
    }
    Some(true)
}

async fn populate_sccache_backend_env_async(
    cfg: &SccacheConfig,
    read_only: bool,
    repo_id: &str,
    target_env: &mut BTreeMap<String, String>,
) -> Option<(bool, Option<SccacheWebDavProxy>)> {
    let rw_mode = if read_only { "READ_ONLY" } else { "READ_WRITE" };
    if let Some(ref remote) = cfg.remote {
        let proxy = match SccacheWebDavProxy::start(remote, read_only, repo_id).await {
            Ok(p) => p,
            Err(err) => {
                warn!(error = %err, "rejected remote sccache proxy configuration");
                return None;
            }
        };
        target_env.insert(
            "SCCACHE_WEBDAV_ENDPOINT".to_string(),
            proxy.local_endpoint(),
        );
        target_env.insert("SCCACHE_WEBDAV_RW_MODE".to_string(), rw_mode.to_string());
        target_env.insert(
            "SCCACHE_WEBDAV_DISABLE_CREATE_DIR".to_string(),
            "true".to_string(),
        );
        // Never expose SCCACHE_WEBDAV_TOKEN or raw key prefix to the sccache daemon.
        return Some((false, Some(proxy)));
    }
    let canon_dir = resolve_local_cache_dir(cfg, read_only, repo_id)?;
    target_env.insert(
        "SCCACHE_DIR".to_string(),
        canon_dir.to_string_lossy().into_owned(),
    );
    target_env.insert("SCCACHE_LOCAL_RW_MODE".to_string(), rw_mode.to_string());
    if !read_only && is_valid_sccache_max_size(&cfg.max_size) {
        target_env.insert(
            "SCCACHE_CACHE_SIZE".to_string(),
            cfg.max_size.trim().to_string(),
        );
    }
    Some((true, None))
}

fn allocate_sccache_socket_dir(prefix: &str) -> Option<(tempfile::TempDir, PathBuf)> {
    let sock_dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .or_else(|_| tempfile::Builder::new().prefix(prefix).tempdir())
        .ok()?;
    crate::fs_cleanup::write_owner_pid_marker(sock_dir.path());
    let sock_path = sock_dir.path().join("s.sock");
    if sock_path.as_os_str().len() >= MAX_UNIX_SOCKET_PATH_BYTES {
        warn!(
            sock_len = sock_path.as_os_str().len(),
            "sccache socket path exceeds safe SUN_LEN budget; skipping wrapper"
        );
        return None;
    }
    Some((sock_dir, sock_path))
}

/// Prepared `sccache` runtime context attached to a single step invocation.
pub(crate) struct PreparedSccacheSession {
    pub(crate) mode: SccacheRuntimeMode,
    pub(crate) redaction_secrets: Vec<String>,
}

pub(crate) enum SccacheRuntimeMode {
    PerStep {
        daemon_env: BTreeMap<String, String>,
        apply_step_sandbox: bool,
        _sock_dir: tempfile::TempDir,
        proxy: Option<SccacheWebDavProxy>,
    },
    Persistent {
        pool: Arc<SccacheDaemonPool>,
        read_only: bool,
    },
}

struct PersistentSccacheDaemon {
    bin: PathBuf,
    _sock_dir: tempfile::TempDir,
    sock_path: PathBuf,
    path_env: Option<String>,
    #[cfg(unix)]
    pg_guard: super::process::ProcessGroupGuard,
    _tracked_child: Option<crate::fs_cleanup::TrackedChildGuard>,
    _proxy: Option<SccacheWebDavProxy>,
    child: Child,
    last_reported: SccacheStats,
}

const SCCACHE_HEALTH_MAX_ATTEMPTS: usize = 3;
const SCCACHE_HEALTH_CONNECT_TIMEOUT: Duration = Duration::from_millis(150);
const SCCACHE_HEALTH_RETRY_DELAY: Duration = Duration::from_millis(25);

async fn probe_sccache_socket_with_retries(
    sock_path: &Path,
    attempts: usize,
    connect_timeout: Duration,
    retry_delay: Duration,
    mut is_alive: impl FnMut() -> bool,
) -> bool {
    let max_attempts = attempts.max(1);
    for attempt in 0..max_attempts {
        if !is_alive() {
            return false;
        }
        #[cfg(unix)]
        let ok = matches!(
            tokio::time::timeout(connect_timeout, tokio::net::UnixStream::connect(sock_path)).await,
            Ok(Ok(_))
        );
        #[cfg(not(unix))]
        let ok = {
            let _ = connect_timeout;
            sock_path.exists()
        };
        if ok {
            return true;
        }
        if attempt + 1 < max_attempts {
            tokio::time::sleep(retry_delay).await;
        }
    }
    false
}

impl PersistentSccacheDaemon {
    async fn is_healthy(&mut self) -> bool {
        let child = &mut self.child;
        probe_sccache_socket_with_retries(
            &self.sock_path,
            SCCACHE_HEALTH_MAX_ATTEMPTS,
            SCCACHE_HEALTH_CONNECT_TIMEOUT,
            SCCACHE_HEALTH_RETRY_DELAY,
            || matches!(child.try_wait(), Ok(None)),
        )
        .await
    }
}

/// Per-worker persistent `sccache` daemon pool strictly partitioned into isolated `READ_ONLY`
/// and `READ_WRITE` Unix domain sockets so untrusted steps never share a writable daemon.
#[derive(Default)]
pub(crate) struct SccacheDaemonPool {
    read_only: tokio::sync::Mutex<Option<PersistentSccacheDaemon>>,
    read_write: tokio::sync::Mutex<Option<PersistentSccacheDaemon>>,
}

impl std::fmt::Debug for SccacheDaemonPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SccacheDaemonPool").finish()
    }
}

impl SccacheDaemonPool {
    pub(crate) async fn ensure_started(
        &self,
        bin_path: &Path,
        cfg: &SccacheConfig,
        read_only: bool,
    ) -> Option<(PathBuf, PathBuf)> {
        let slot = if read_only {
            &self.read_only
        } else {
            &self.read_write
        };
        let mut guard = slot.lock().await;
        if let Some(daemon) = guard.as_mut() {
            if daemon.bin == bin_path && daemon.is_healthy().await {
                return Some((daemon.bin.clone(), daemon.sock_path.clone()));
            }
            #[cfg(unix)]
            daemon.pg_guard.kill_now();
            let _ = daemon.child.kill().await;
            let _ = daemon.child.wait().await;
        }
        *guard = None;

        let prefix = if read_only { "sxsc-ro-" } else { "sxsc-rw-" };
        let (sock_dir, sock_path) = allocate_sccache_socket_dir(prefix)?;
        let mut daemon_env = BTreeMap::new();
        for key in ["PATH", "TMPDIR"] {
            if let Ok(val) = std::env::var(key) {
                daemon_env.insert(key.to_string(), val);
            }
        }
        let path_env = daemon_env.get("PATH").cloned();
        daemon_env.insert(
            "RUSTC_WRAPPER".to_string(),
            bin_path.to_string_lossy().into_owned(),
        );
        daemon_env.insert(
            "SCCACHE_SERVER_UDS".to_string(),
            sock_path.to_string_lossy().into_owned(),
        );
        daemon_env.insert(
            "SCCACHE_IDLE_TIMEOUT".to_string(),
            SCCACHE_IDLE_TIMEOUT_SECS.to_string(),
        );
        daemon_env.insert("SCCACHE_NO_DAEMON".to_string(), "1".to_string());
        let (_is_local, proxy) =
            populate_sccache_backend_env_async(cfg, read_only, "", &mut daemon_env).await?;

        let started = spawn_sccache_daemon(bin_path, &sock_path, &daemon_env, None).await?;
        *guard = Some(PersistentSccacheDaemon {
            bin: bin_path.to_path_buf(),
            _sock_dir: sock_dir,
            sock_path: sock_path.clone(),
            path_env,
            #[cfg(unix)]
            pg_guard: started.pg_guard,
            _tracked_child: started.tracked_child,
            _proxy: proxy,
            child: started.child,
            last_reported: SccacheStats::default(),
        });
        Some((bin_path.to_path_buf(), sock_path))
    }

    pub(crate) async fn collect_stats_delta(
        &self,
        read_only: bool,
        collect_stats: bool,
    ) -> SccacheStats {
        if !collect_stats {
            return SccacheStats::default();
        }
        let slot = if read_only {
            &self.read_only
        } else {
            &self.read_write
        };
        let mut guard = slot.lock().await;
        let Some(daemon) = guard.as_mut() else {
            return SccacheStats::default();
        };
        let Some(current) =
            fetch_sccache_stats(&daemon.bin, &daemon.sock_path, daemon.path_env.as_deref()).await
        else {
            return SccacheStats::default();
        };
        let delta = SccacheStats {
            hits: current.hits.saturating_sub(daemon.last_reported.hits),
            misses: current.misses.saturating_sub(daemon.last_reported.misses),
        };
        daemon.last_reported = current;
        delta
    }
}

/// Injects trusted runner-owned `RUSTC_WRAPPER` / `SCCACHE_*` environment variables (never
/// injecting `SCCACHE_WEBDAV_TOKEN` into step or daemon env) and returns the prepared session.
pub(crate) async fn prepare_sccache_session(
    cfg: Option<&SccacheConfig>,
    pool: &Arc<SccacheDaemonPool>,
    sandbox_config: &KernelSandboxConfig,
    step: &StepSpec,
    ctx: &StepDispatchContext,
    scoped_env: &mut BTreeMap<String, String>,
) -> Result<Option<PreparedSccacheSession>, RunnerError> {
    let Some(cfg) = cfg else {
        return Ok(None);
    };
    let path_env = std::env::var("PATH").ok();
    let Some(bin_path) = resolve_sccache_binary(&cfg.binary, path_env.as_deref()) else {
        debug!(
            binary = %cfg.binary.display(),
            "sccache binary not found; proceeding without compiler cache wrapper"
        );
        return Ok(None);
    };
    let read_only = resolve_sccache_read_only(cfg, step, ctx);
    let mut redaction_secrets = Vec::new();
    if let Some(token) = cfg
        .remote
        .as_ref()
        .and_then(|r| r.bearer_token.as_ref())
        .filter(|t| !t.trim().is_empty())
    {
        redaction_secrets.push(token.clone());
    }

    let mut use_persistent = cfg.persistent_daemon;
    if use_persistent && sandbox_config.is_enabled() {
        if sandbox_config.mode == KernelIsolationMode::Strict {
            return Err(RunnerError::Sandbox(format!(
                "step '{}' cannot use unsandboxed persistent sccache daemon under strict kernel isolation",
                step.id
            )));
        }
        warn!(
            step = %step.id,
            "downgrading persistent sccache daemon to sandboxed per-step mode while kernel isolation is active"
        );
        use_persistent = false;
    }

    if !use_persistent
        && cfg.remote.is_some()
        && sandbox_config.is_enabled()
        && sandbox_config.isolate_network
    {
        if sandbox_config.mode == KernelIsolationMode::Strict {
            return Err(RunnerError::Sandbox(format!(
                "step '{}' cannot combine remote sccache WebDAV proxy with strict isolate_network",
                step.id
            )));
        }
        warn!(
            step = %step.id,
            "skipping remote sccache because isolate_network prevents reaching host loopback proxy"
        );
        return Ok(None);
    }

    if use_persistent {
        let Some((daemon_bin, sock_path)) = pool.ensure_started(&bin_path, cfg, read_only).await
        else {
            return Ok(None);
        };
        scoped_env.insert(
            "RUSTC_WRAPPER".to_string(),
            daemon_bin.to_string_lossy().into_owned(),
        );
        scoped_env.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());
        scoped_env.insert(
            "SCCACHE_SERVER_UDS".to_string(),
            sock_path.to_string_lossy().into_owned(),
        );
        scoped_env.insert("SCCACHE_NO_DAEMON".to_string(), "1".to_string());
        return Ok(Some(PreparedSccacheSession {
            mode: SccacheRuntimeMode::Persistent {
                pool: Arc::clone(pool),
                read_only,
            },
            redaction_secrets,
        }));
    }

    let mut daemon_env = BTreeMap::new();
    let Some((is_local, proxy)) =
        populate_sccache_backend_env_async(cfg, read_only, &ctx.repo_id, &mut daemon_env).await
    else {
        return Ok(None);
    };
    let Some((sock_dir, sock_path)) = allocate_sccache_socket_dir("sxsc-") else {
        return Ok(None);
    };

    scoped_env.insert(
        "RUSTC_WRAPPER".to_string(),
        bin_path.to_string_lossy().into_owned(),
    );
    scoped_env.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());
    scoped_env.insert(
        "SCCACHE_SERVER_UDS".to_string(),
        sock_path.to_string_lossy().into_owned(),
    );
    scoped_env.insert(
        "SCCACHE_IDLE_TIMEOUT".to_string(),
        SCCACHE_IDLE_TIMEOUT_SECS.to_string(),
    );
    scoped_env.insert("SCCACHE_NO_DAEMON".to_string(), "1".to_string());

    if is_local {
        // Local-disk per-step mode keeps SCCACHE_DIR/RW_MODE in scoped_env so Landlock confines
        // the step's foreground sccache server strictly to READ_ONLY or READ_WRITE cache access.
        for (k, v) in &daemon_env {
            scoped_env.insert(k.clone(), v.clone());
        }
    }
    for key in ["PATH", "TMPDIR"] {
        if let Ok(val) = std::env::var(key) {
            daemon_env.entry(key.to_string()).or_insert(val);
        }
    }
    daemon_env.insert(
        "RUSTC_WRAPPER".to_string(),
        bin_path.to_string_lossy().into_owned(),
    );
    daemon_env.insert(
        "SCCACHE_SERVER_UDS".to_string(),
        sock_path.to_string_lossy().into_owned(),
    );
    daemon_env.insert(
        "SCCACHE_IDLE_TIMEOUT".to_string(),
        SCCACHE_IDLE_TIMEOUT_SECS.to_string(),
    );
    daemon_env.insert("SCCACHE_NO_DAEMON".to_string(), "1".to_string());

    Ok(Some(PreparedSccacheSession {
        mode: SccacheRuntimeMode::PerStep {
            daemon_env,
            apply_step_sandbox: sandbox_config.is_enabled(),
            _sock_dir: sock_dir,
            proxy,
        },
        redaction_secrets,
    }))
}

#[cfg(test)]
pub(crate) fn prepare_sccache_env(
    cfg: Option<&SccacheConfig>,
    step: &StepSpec,
    ctx: &StepDispatchContext,
    scoped_env: &mut BTreeMap<String, String>,
) -> Option<tempfile::TempDir> {
    let cfg = cfg?;
    let path_env = std::env::var("PATH").ok();
    let bin_path = resolve_sccache_binary(&cfg.binary, path_env.as_deref())?;
    let read_only = resolve_sccache_read_only(cfg, step, ctx);
    let mut backend_env = BTreeMap::new();
    let is_local = populate_sccache_backend_env(cfg, read_only, &mut backend_env)?;
    let (sock_dir, sock_path) = allocate_sccache_socket_dir("sxsc-")?;

    scoped_env.insert(
        "RUSTC_WRAPPER".to_string(),
        bin_path.to_string_lossy().into_owned(),
    );
    scoped_env.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());
    if is_local {
        for (k, v) in backend_env {
            scoped_env.insert(k, v);
        }
    }
    scoped_env.insert(
        "SCCACHE_SERVER_UDS".to_string(),
        sock_path.to_string_lossy().into_owned(),
    );
    scoped_env.insert(
        "SCCACHE_IDLE_TIMEOUT".to_string(),
        SCCACHE_IDLE_TIMEOUT_SECS.to_string(),
    );
    scoped_env.insert("SCCACHE_NO_DAEMON".to_string(), "1".to_string());
    Some(sock_dir)
}

/// Removes runner-injected `RUSTC_WRAPPER` and `SCCACHE_*` vars when `sccache` fails to start.
pub(crate) fn strip_sccache_env(env: &mut BTreeMap<String, String>) {
    env.remove("RUSTC_WRAPPER");
    env.retain(|k, _| !k.starts_with("SCCACHE_"));
}

struct SpawnedSccacheDaemon {
    child: Child,
    #[cfg(unix)]
    pg_guard: super::process::ProcessGroupGuard,
    tracked_child: Option<crate::fs_cleanup::TrackedChildGuard>,
}

async fn spawn_sccache_daemon(
    bin: &Path,
    sock_path: &Path,
    daemon_env: &BTreeMap<String, String>,
    sandbox: Option<&Arc<PreparedStepSandbox>>,
) -> Option<SpawnedSccacheDaemon> {
    let mut cmd = Command::new(bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env_clear()
        .envs(daemon_env)
        .env("SCCACHE_START_SERVER", "1")
        .env("SCCACHE_NO_DAEMON", "1");
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(target_os = "linux")]
    if let Some(sb) = sandbox
        && sb.has_pre_exec_hooks()
    {
        let sandbox_for_child = Arc::clone(sb);
        // SAFETY: `PreparedStepSandbox::apply_in_pre_exec` performs only async-signal-safe
        // syscalls on pre-opened fds and pre-formatted buffers owned by `sandbox_for_child`.
        unsafe {
            cmd.pre_exec(move || sandbox_for_child.apply_in_pre_exec());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = sandbox;

    let mut child = match super::process::spawn_command_retrying_etxtbsy(&mut cmd).await {
        Ok(c) => c,
        Err(err) => {
            warn!(bin = %bin.display(), error = %err, "failed spawning sccache server");
            return None;
        }
    };
    #[cfg(unix)]
    let mut pg_guard = super::process::ProcessGroupGuard::new(child.id());
    let tracked_child = child
        .id()
        .and_then(|pid| crate::fs_cleanup::TrackedChildGuard::register("sccache", pid, true));

    let deadline = Instant::now() + SCCACHE_START_TIMEOUT;
    loop {
        #[cfg(unix)]
        let ready = tokio::time::timeout(
            Duration::from_millis(100),
            tokio::net::UnixStream::connect(sock_path),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        #[cfg(not(unix))]
        let ready = sock_path.exists();
        if ready {
            return Some(SpawnedSccacheDaemon {
                child,
                #[cfg(unix)]
                pg_guard,
                tracked_child,
            });
        }
        if let Ok(Some(status)) = child.try_wait() {
            debug!(%status, "sccache server exited before creating socket");
            #[cfg(unix)]
            pg_guard.kill_now();
            return None;
        }
        if Instant::now() >= deadline {
            warn!(sock = %sock_path.display(), "timed out waiting for sccache server socket");
            #[cfg(unix)]
            pg_guard.kill_now();
            let _ = child.kill().await;
            let _ = child.wait().await;
            return None;
        }
        tokio::time::sleep(SCCACHE_START_POLL).await;
    }
}

async fn fetch_sccache_stats(
    bin: &Path,
    sock_path: &Path,
    path_env: Option<&str>,
) -> Option<SccacheStats> {
    let sock_str = sock_path.to_string_lossy().into_owned();
    let mut stats_cmd = Command::new(bin);
    stats_cmd
        .args(["--show-stats", "--stats-format=json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env_clear()
        .env("SCCACHE_SERVER_UDS", &sock_str)
        .env("SCCACHE_NO_DAEMON", "1");
    #[cfg(unix)]
    stats_cmd.process_group(0);
    if let Some(path) = path_env {
        stats_cmd.env("PATH", path);
    }
    match tokio::time::timeout(SCCACHE_STATS_TIMEOUT, stats_cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => parse_sccache_stats_json(&out.stdout),
        _ => None,
    }
}

/// Per-step foreground `sccache` server spawned inside the step's kernel sandbox (for both
/// local disk and remote WebDAV routed through the host-side [`SccacheWebDavProxy`]).
pub(crate) struct SccacheServerGuard {
    bin: PathBuf,
    sock_path: PathBuf,
    path_env: Option<String>,
    #[cfg(unix)]
    pg_guard: super::process::ProcessGroupGuard,
    _tracked_child: Option<crate::fs_cleanup::TrackedChildGuard>,
    _proxy: Option<SccacheWebDavProxy>,
    daemon_sandbox: Option<Arc<PreparedStepSandbox>>,
    child: Child,
}

impl SccacheServerGuard {
    pub(crate) async fn maybe_start_with_env(
        daemon_env: &BTreeMap<String, String>,
        sandbox: Option<&Arc<PreparedStepSandbox>>,
        proxy: Option<SccacheWebDavProxy>,
    ) -> Option<Self> {
        let bin = PathBuf::from(daemon_env.get("RUSTC_WRAPPER")?);
        let sock_path = PathBuf::from(daemon_env.get("SCCACHE_SERVER_UDS")?);
        let path_env = daemon_env.get("PATH").cloned();
        let started = spawn_sccache_daemon(&bin, &sock_path, daemon_env, sandbox).await?;
        Some(Self {
            bin,
            sock_path,
            path_env,
            #[cfg(unix)]
            pg_guard: started.pg_guard,
            _tracked_child: started.tracked_child,
            _proxy: proxy,
            daemon_sandbox: sandbox.cloned(),
            child: started.child,
        })
    }

    pub(crate) async fn collect_stats_and_stop(mut self, collect_stats: bool) -> SccacheStats {
        let stats = if collect_stats {
            fetch_sccache_stats(&self.bin, &self.sock_path, self.path_env.as_deref())
                .await
                .unwrap_or_default()
        } else {
            SccacheStats::default()
        };

        let sock_str = self.sock_path.to_string_lossy().into_owned();
        let mut stop_cmd = Command::new(&self.bin);
        stop_cmd
            .arg("--stop-server")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .env_clear()
            .env("SCCACHE_SERVER_UDS", &sock_str)
            .env("SCCACHE_NO_DAEMON", "1");
        #[cfg(unix)]
        stop_cmd.process_group(0);
        if let Some(ref path) = self.path_env {
            stop_cmd.env("PATH", path);
        }
        let _ = tokio::time::timeout(SCCACHE_STOP_TIMEOUT, stop_cmd.status()).await;

        #[cfg(unix)]
        self.pg_guard.kill_now();
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        drop(self._proxy);
        if let Some(dsb) = self.daemon_sandbox {
            let _ = dsb.cleanup().await;
        }
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LocalIsolatedRunner, OverlayIsolatedRunner, SandboxRunner};
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, ResourceLimits,
    };

    fn mk_step(id: &str, cmd: Vec<&str>) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: cmd.into_iter().map(String::from).collect(),
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: BTreeMap::new(),
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
        }
    }

    #[cfg(unix)]
    fn mock_sccache_python_uds_snippet(max_runtime_secs: u64) -> String {
        format!(
            r#"import ctypes, os, signal, socket, sys, time
orig_ppid = os.getppid()
deadline = time.monotonic() + {max_runtime_secs}
try:
    ctypes.CDLL("libc.so.6").prctl(1, signal.SIGTERM)
except Exception:
    pass
if os.getppid() != orig_ppid or os.getppid() == 1:
    sys.exit(0)
p = os.environ["SCCACHE_SERVER_UDS"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p); s.listen(8); s.settimeout(0.1)
run = True
def stop(*_):
    global run
    run = False
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
while run and os.path.exists(p) and time.monotonic() < deadline and os.getppid() == orig_ppid:
    try:
        c, _ = s.accept(); c.close()
    except socket.timeout:
        pass
    except OSError:
        break
s.close()
if os.path.exists(p):
    os.unlink(p)"#
        )
    }

    #[test]
    fn validates_max_size_binary_read_only_and_stats_json() {
        for ok in [
            "1", "512", "10G", "10g", "512MiB", "1024KiB", "2TB", "4k", "8mb", "1TiB",
        ] {
            assert!(is_valid_sccache_max_size(ok), "expected valid: {ok}");
        }
        for bad in [
            "", "   ", "0", "0G", "-5G", "+5G", "10X", "10 G", "1 0G", "G", "10G\n", "10G\t",
            "10GiBB",
        ] {
            assert!(!is_valid_sccache_max_size(bad), "expected invalid: {bad:?}");
        }

        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("fake-sccache");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let sub_dir = tmp.path().join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let sub_bin = sub_dir.join("fake-sccache");
        std::fs::write(&sub_bin, b"#!/bin/sh\n").unwrap();
        assert_eq!(resolve_sccache_binary(&bin, None), Some(bin.clone()));
        assert_eq!(
            resolve_sccache_binary(Path::new("fake-sccache"), tmp.path().to_str()),
            Some(bin.clone())
        );
        assert_eq!(resolve_sccache_binary(Path::new(""), None), None);
        assert_eq!(resolve_sccache_binary(Path::new(""), bin.to_str()), None);
        assert_eq!(
            resolve_sccache_binary(Path::new("sub/fake-sccache"), tmp.path().to_str()),
            None
        );
        assert_eq!(
            resolve_sccache_binary(Path::new("fake-sccache"), Some("/nonexistent-dir")),
            None
        );
        assert_eq!(
            resolve_sccache_binary(&tmp.path().join("missing"), None),
            None
        );

        let base_cfg = SccacheConfig {
            binary: bin.clone(),
            cache_dir: Some(tmp.path().join("cache")),
            max_size: "10G".into(),
            force_read_only: false,
            remote: None,
            persistent_daemon: false,
        };
        let trusted_step = mk_step("build", vec!["true"]);
        let trusted_ctx = StepDispatchContext {
            allow_compiler_cache_write: true,
            risk_level: "LOW".into(),
            ..Default::default()
        };
        assert!(!resolve_sccache_read_only(
            &base_cfg,
            &trusted_step,
            &trusted_ctx
        ));

        // Verify every single fail-closed OR clause independently.
        let mut forced = base_cfg.clone();
        forced.force_read_only = true;
        assert!(resolve_sccache_read_only(
            &forced,
            &trusted_step,
            &trusted_ctx
        ));

        let mut no_write = trusted_ctx.clone();
        no_write.allow_compiler_cache_write = false;
        assert!(resolve_sccache_read_only(
            &base_cfg,
            &trusted_step,
            &no_write
        ));

        let mut req_eph = trusted_ctx.clone();
        req_eph.require_ephemeral_vm = true;
        assert!(resolve_sccache_read_only(
            &base_cfg,
            &trusted_step,
            &req_eph
        ));

        let mut high = trusted_ctx.clone();
        high.risk_level = "high".into();
        assert!(resolve_sccache_read_only(&base_cfg, &trusted_step, &high));

        let mut eph_step = trusted_step.clone();
        eph_step.isolation = IsolationTier::EphemeralVm;
        assert!(resolve_sccache_read_only(
            &base_cfg,
            &eph_step,
            &trusted_ctx
        ));

        let mut rel_step = trusted_step;
        rel_step.stage = Stage::Release;
        assert!(resolve_sccache_read_only(
            &base_cfg,
            &rel_step,
            &trusted_ctx
        ));

        // JSON stats formats (nested counts object, plain integers, empty counts, invalid).
        let nested = br#"{"stats":{"cache_hits":{"counts":{"Rust":12,"C":3}},"cache_misses":{"counts":{"Rust":4}}}}"#;
        assert_eq!(
            parse_sccache_stats_json(nested),
            Some(SccacheStats {
                hits: 15,
                misses: 4
            })
        );
        let flat = br#"{"stats":{"cache_hits":7,"cache_misses":2}}"#;
        assert_eq!(
            parse_sccache_stats_json(flat),
            Some(SccacheStats { hits: 7, misses: 2 })
        );
        let empty = br#"{"stats":{"cache_hits":{"counts":{}},"cache_misses":{"counts":{}}}}"#;
        assert_eq!(
            parse_sccache_stats_json(empty),
            Some(SccacheStats { hits: 0, misses: 0 })
        );
        assert_eq!(parse_sccache_stats_json(b"not-json"), None);
        assert_eq!(parse_sccache_stats_json(br#"{"stats":{}}"#), None);

        let mut env = BTreeMap::new();
        env.insert("RUSTC_WRAPPER".into(), "/bin/sccache".into());
        env.insert("SCCACHE_DIR".into(), "/cache".into());
        env.insert("SCCACHE_LOCAL_RW_MODE".into(), "READ_ONLY".into());
        env.insert("KEEP".into(), "1".into());
        strip_sccache_env(&mut env);
        assert_eq!(env.len(), 1);
        assert_eq!(env.get("KEEP").map(String::as_str), Some("1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_sccache_lifecycle_env_tamper_protection_and_landlock_read_only() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("sccache-cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let fake_bin = tmp.path().join("sccache");
        let py_snippet = mock_sccache_python_uds_snippet(30);
        let script = format!(
            r#"#!/bin/sh
if [ "${{SCCACHE_START_SERVER:-0}}" = "1" ]; then
  if [ -n "${{SCCACHE_DIR:-}}" ]; then
    if printf 'w\n' > "${{SCCACHE_DIR}}/probe-${{SCCACHE_LOCAL_RW_MODE}}.txt" 2>/dev/null; then
      printf 'writable\n' > "${{SCCACHE_DIR}}/status.txt" 2>/dev/null || true
    else
      printf 'readonly\n' > "${{TMPDIR:-/tmp}}/sumex-sccache-probe" 2>/dev/null || true
    fi
  fi
  PY=/usr/bin/python3
  [ -x "$PY" ] || PY=python3
  exec "$PY" -c '{py_snippet}'
fi
if [ "${{1:-}}" = "--show-stats" ]; then
  printf '{{"stats":{{"cache_hits":{{"counts":{{"Rust":9}}}},"cache_misses":{{"counts":{{"Rust":3}}}}}}}}\n'
  exit 0
fi
if [ "${{1:-}}" = "--stop-server" ]; then
  rm -f "${{SCCACHE_SERVER_UDS}}"
  exit 0
fi
exit 0
"#
        );
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = SccacheConfig {
            binary: fake_bin.clone(),
            cache_dir: Some(cache_dir.clone()),
            max_size: "4G".into(),
            force_read_only: false,
            remote: None,
            persistent_daemon: false,
        };

        // 1. Trusted READ_WRITE run populates hits/misses, writes probe, ignores hostile step.env.
        let mut step = mk_step(
            "build-rw",
            vec![
                "sh",
                "-c",
                "printf '%s|%s|%s|%s\n' \"$RUSTC_WRAPPER\" \"$SCCACHE_LOCAL_RW_MODE\" \"$SCCACHE_CACHE_SIZE\" \"$CARGO_INCREMENTAL\"",
            ],
        );
        step.env
            .insert("SCCACHE_LOCAL_RW_MODE".into(), "TAMPER".into());
        step.env.insert("RUSTC_WRAPPER".into(), "/bin/evil".into());
        let trusted_ctx = StepDispatchContext {
            repo_id: "fike/sumex".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let rw_runner =
            LocalIsolatedRunner::with_extra_env(BTreeMap::new()).with_sccache(cfg.clone());
        let out_rw = rw_runner
            .execute_step_with_context(ws.path(), &step, &trusted_ctx)
            .await
            .unwrap();
        assert_eq!(out_rw.exit_code, 0);
        let stdout_rw = String::from_utf8_lossy(&out_rw.stdout);
        assert_eq!(
            stdout_rw.trim(),
            format!("{}|READ_WRITE|4G|0", fake_bin.display())
        );
        assert_eq!(out_rw.compiler_cache_hits, 9);
        assert_eq!(out_rw.compiler_cache_misses, 3);
        let repo_scope = crate::cargo_slots::derive_repo_scope_for_id("fike/sumex");
        let scoped_cache_dir = cache_dir.join(&repo_scope);
        assert!(scoped_cache_dir.join("probe-READ_WRITE.txt").exists());
        assert!(!cache_dir.join("probe-READ_WRITE.txt").exists());

        // 2. Untrusted HIGH-risk run via OverlayIsolatedRunner (with Landlock) enforces READ_ONLY.
        let ro_step = mk_step(
            "build-ro",
            vec![
                "sh",
                "-c",
                "printf '%s|%s|%s\n' \"$SCCACHE_LOCAL_RW_MODE\" \"${SCCACHE_CACHE_SIZE:-unset}\" \"$CARGO_INCREMENTAL\"",
            ],
        );
        let ro_ctx = StepDispatchContext {
            repo_id: "fike/sumex".into(),
            risk_level: "HIGH".into(),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let ro_runner = OverlayIsolatedRunner::with_extra_env(BTreeMap::new()).with_sccache(cfg);
        let out_ro = ro_runner
            .execute_step_with_context(ws.path(), &ro_step, &ro_ctx)
            .await
            .unwrap();
        assert_eq!(out_ro.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out_ro.stdout).trim(),
            "READ_ONLY|unset|0"
        );
        assert_eq!(out_ro.compiler_cache_hits, 9);
        assert_eq!(out_ro.compiler_cache_misses, 3);
        #[cfg(target_os = "linux")]
        if ro_runner
            .last_isolation_report()
            .is_some_and(|r| r.landlock.is_enforced())
        {
            assert!(
                !scoped_cache_dir.join("probe-READ_ONLY.txt").exists(),
                "Landlock must block writes to SCCACHE_DIR in READ_ONLY mode"
            );
        }

        // 3. Reject unsafe cache_dir ("/") and missing read-only cache_dir.
        let mut env = BTreeMap::new();
        let bad_cfg = SccacheConfig {
            binary: fake_bin.clone(),
            cache_dir: Some(PathBuf::from("/")),
            max_size: "1G".into(),
            force_read_only: false,
            remote: None,
            persistent_daemon: false,
        };
        assert!(prepare_sccache_env(Some(&bad_cfg), &ro_step, &trusted_ctx, &mut env).is_none());
        let missing_ro = SccacheConfig {
            binary: fake_bin,
            cache_dir: Some(tmp.path().join("does-not-exist")),
            max_size: "1G".into(),
            force_read_only: true,
            remote: None,
            persistent_daemon: false,
        };
        assert!(prepare_sccache_env(Some(&missing_ro), &ro_step, &trusted_ctx, &mut env).is_none());
        assert!(env.is_empty());

        // 4. Graceful fallback when sccache exits immediately without creating socket.
        let fail_bin = tmp.path().join("bad-sccache");
        std::fs::write(&fail_bin, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fail_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fail_cfg = SccacheConfig {
            binary: fail_bin,
            cache_dir: Some(cache_dir),
            max_size: "1G".into(),
            force_read_only: false,
            remote: None,
            persistent_daemon: false,
        };
        let fail_step = mk_step(
            "build-fallback",
            vec!["sh", "-c", "printf '%s' \"${RUSTC_WRAPPER:-none}\""],
        );
        let fail_runner =
            LocalIsolatedRunner::with_extra_env(BTreeMap::new()).with_sccache(fail_cfg);
        let out_fb = fail_runner
            .execute_step_with_context(ws.path(), &fail_step, &trusted_ctx)
            .await
            .unwrap();
        assert_eq!(out_fb.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out_fb.stdout), "none");
        assert_eq!(out_fb.compiler_cache_hits, 0);
        assert_eq!(out_fb.compiler_cache_misses, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ignores_sccache_stats_json_when_show_stats_exits_nonzero() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("sccache-cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let fake_bin = tmp.path().join("sccache-bad-stats");
        let py_snippet = mock_sccache_python_uds_snippet(30);
        let script = format!(
            r#"#!/bin/sh
if [ "${{SCCACHE_START_SERVER:-0}}" = "1" ]; then
  PY=/usr/bin/python3
  [ -x "$PY" ] || PY=python3
  exec "$PY" -c '{py_snippet}'
fi
if [ "${{1:-}}" = "--show-stats" ]; then
  printf '{{"stats":{{"cache_hits":5,"cache_misses":2}}}}\n'
  exit 1
fi
if [ "${{1:-}}" = "--stop-server" ]; then
  rm -f "${{SCCACHE_SERVER_UDS}}"
  exit 0
fi
exit 0
"#
        );
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = SccacheConfig {
            binary: fake_bin,
            cache_dir: Some(cache_dir),
            max_size: "1G".into(),
            force_read_only: false,
            remote: None,
            persistent_daemon: false,
        };
        let step = mk_step("noop", vec!["true"]);
        let ctx = StepDispatchContext {
            repo_id: "fike/sumex".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let runner = LocalIsolatedRunner::with_extra_env(BTreeMap::new()).with_sccache(cfg);
        let out = runner
            .execute_step_with_context(ws.path(), &step, &ctx)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.compiler_cache_hits, 0);
        assert_eq!(out.compiler_cache_misses, 0);
    }

    #[tokio::test]
    async fn pr_r1_sccache_disables_idle_daemon_and_skips_stats_on_timeout() {
        use crate::RunnerError;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let stats_marker = tmp.path().join("stats-called");
        let fake_bin = tmp.path().join("sccache-timeout");
        let py_snippet = mock_sccache_python_uds_snippet(30);
        let script = format!(
            r#"#!/bin/sh
if [ "${{SCCACHE_START_SERVER:-0}}" = "1" ]; then
  PY=/usr/bin/python3
  [ -x "$PY" ] || PY=python3
  exec "$PY" -c '{py_snippet}'
fi
if [ "${{1:-}}" = "--show-stats" ]; then
  : > "{}"
  printf '{{"stats":{{"cache_hits":1,"cache_misses":0}}}}\n'
  exit 0
fi
if [ "${{1:-}}" = "--stop-server" ]; then
  rm -f "${{SCCACHE_SERVER_UDS}}"
  exit 0
fi
exit 0
"#,
            stats_marker.display()
        );
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = SccacheConfig {
            binary: fake_bin,
            cache_dir: Some(cache_dir),
            max_size: "1G".into(),
            force_read_only: false,
            remote: None,
            persistent_daemon: false,
        };
        let mut scoped_env = BTreeMap::new();
        let step = mk_step("env-check", vec!["true"]);
        let ctx = StepDispatchContext {
            repo_id: "fike/sumex".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let _sock = prepare_sccache_env(Some(&cfg), &step, &ctx, &mut scoped_env).unwrap();
        assert_eq!(
            scoped_env.get("SCCACHE_IDLE_TIMEOUT").map(String::as_str),
            Some("0")
        );
        assert_eq!(
            scoped_env.get("SCCACHE_NO_DAEMON").map(String::as_str),
            Some("1")
        );

        let mut slow_step = mk_step("slow", vec!["sleep", "5"]);
        slow_step.resources.timeout_ms = 100;
        let runner = LocalIsolatedRunner::with_extra_env(BTreeMap::new()).with_sccache(cfg);
        let err = runner
            .execute_step_with_context(ws.path(), &slow_step, &ctx)
            .await
            .unwrap_err();
        assert!(matches!(err, RunnerError::TimedOut { .. }), "got: {err:?}");
        assert!(
            !stats_marker.exists(),
            "--show-stats must be skipped when step times out"
        );
    }

    #[test]
    fn issue_309_validates_remote_endpoint_prefix_token_and_redacts_debug() {
        assert_eq!(
            validate_sccache_remote_endpoint("http://sumex-cp:8080/cache/sccache").unwrap(),
            "http://sumex-cp:8080/cache/sccache"
        );
        assert_eq!(
            validate_sccache_remote_endpoint("http://sumex-cp:8080/cache/sccache/").unwrap(),
            "http://sumex-cp:8080/cache/sccache"
        );
        assert_eq!(
            validate_sccache_remote_endpoint("http://sumex-cp:8080/").unwrap(),
            "http://sumex-cp:8080"
        );
        assert_eq!(
            validate_sccache_remote_endpoint("http://sumex-cp:8080").unwrap(),
            "http://sumex-cp:8080"
        );
        assert_eq!(
            validate_sccache_remote_endpoint("HTTPS://cache.internal/").unwrap(),
            "https://cache.internal"
        );
        assert_eq!(
            validate_sccache_remote_endpoint("http://[::1]:8080/cache/sccache/").unwrap(),
            "http://[::1]:8080/cache/sccache"
        );
        assert_eq!(
            validate_sccache_remote_endpoint("http://[::1]/cache").unwrap(),
            "http://[::1]/cache"
        );
        for bad in [
            "",
            "   ",
            "ftp://cache/path",
            "http://",
            "http://:8080/path",
            "http://user:pass@cache/path",
            "http://cache/path?q=1",
            "http://cache/path#frag",
            "http://cache/path\\x",
            "http://cache/../escape",
            "http://cache/a//b",
            "http://cache:0/path",
            "http://cache:99999/path",
            "http://[::1/path",
            "http://[::1]bad/path",
            "http://[not-ipv6]/path",
            "http://ca che/path",
            "http://cache/path\n",
        ] {
            assert!(
                validate_sccache_remote_endpoint(bad).is_err(),
                "expected invalid endpoint: {bad:?}"
            );
        }

        assert_eq!(
            validate_sccache_key_prefix("  rust/pool-a  ").unwrap(),
            "rust/pool-a"
        );
        let max_prefix = "p".repeat(MAX_SCCACHE_KEY_PREFIX_BYTES);
        assert!(validate_sccache_key_prefix(&max_prefix).is_ok());
        assert!(
            validate_sccache_key_prefix(&"p".repeat(MAX_SCCACHE_KEY_PREFIX_BYTES + 1)).is_err()
        );
        assert!(validate_sccache_key_prefix("../bad").is_err());
        assert!(validate_sccache_key_prefix("").is_err());

        assert!(is_valid_sccache_bearer_token("tok_abc_123"));
        assert!(!is_valid_sccache_bearer_token(""));
        assert!(!is_valid_sccache_bearer_token("   "));
        assert!(!is_valid_sccache_bearer_token("tok\nheader"));
        assert!(!is_valid_sccache_bearer_token("tok\rheader"));
        assert!(!is_valid_sccache_bearer_token("tok\0null"));

        let secret_val = format!("tok_{}", "z".repeat(24));
        let remote = SccacheRemoteConfig {
            endpoint: "http://127.0.0.1:8080/cache/sccache/".into(),
            bearer_token: Some(secret_val.clone()),
            key_prefix: Some("pool-a".into()),
        };
        let dbg = format!("{remote:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&secret_val));
        assert!(format!("{:?}", SccacheDaemonPool::default()).contains("SccacheDaemonPool"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_309_remote_webdav_hides_token_and_persistent_daemon_isolates_ro_rw_with_deltas()
    {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let fake_bin = tmp.path().join("sccache-remote");
        let py_snippet = mock_sccache_python_uds_snippet(30);
        let script = format!(
            r#"#!/bin/sh
STATE_DIR="{}"
if [ "${{SCCACHE_START_SERVER:-0}}" = "1" ]; then
  TAG="${{SCCACHE_WEBDAV_RW_MODE:-unknown}}"
  printf '%s|%s|%s|%s|%s|%s\n' "$$" "$SCCACHE_SERVER_UDS" "${{SCCACHE_WEBDAV_ENDPOINT:-}}" "${{SCCACHE_WEBDAV_TOKEN:-}}" "${{SCCACHE_WEBDAV_KEY_PREFIX:-}}" "${{SCCACHE_WEBDAV_DISABLE_CREATE_DIR:-}}" >> "$STATE_DIR/started-$TAG.log"
  printf '0\n' > "$STATE_DIR/count-$TAG"
  PY=/usr/bin/python3
  [ -x "$PY" ] || PY=python3
  exec "$PY" -c '{py_snippet}'
fi
if [ "${{1:-}}" = "--show-stats" ]; then
  CASE_TAG="RW"
  case "${{SCCACHE_SERVER_UDS:-}}" in
    *sxsc-ro-*) CASE_TAG="RO" ;;
  esac
  COUNT_FILE="$STATE_DIR/stats-$CASE_TAG"
  N=0
  if [ -f "$COUNT_FILE" ]; then
    N=$(cat "$COUNT_FILE")
  fi
  N=$((N + 1))
  printf '%s\n' "$N" > "$COUNT_FILE"
  if [ "$CASE_TAG" = "RO" ]; then
    printf '{{"stats":{{"cache_hits":{{"counts":{{"Rust":2}}}},"cache_misses":{{"counts":{{"Rust":1}}}}}}}}\n'
  elif [ "$N" -eq 1 ]; then
    printf '{{"stats":{{"cache_hits":{{"counts":{{"Rust":3}}}},"cache_misses":{{"counts":{{"Rust":1}}}}}}}}\n'
  else
    printf '{{"stats":{{"cache_hits":{{"counts":{{"Rust":7}}}},"cache_misses":{{"counts":{{"Rust":2}}}}}}}}\n'
  fi
  exit 0
fi
if [ "${{1:-}}" = "--stop-server" ]; then
  rm -f "${{SCCACHE_SERVER_UDS}}"
  exit 0
fi
exit 0
"#,
            state_dir.display()
        );
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let token = format!("wk_{}", "s".repeat(20));

        // 1. Per-step remote WebDAV mode hides SCCACHE_WEBDAV_TOKEN from child and scrubs echo.
        let per_step_cfg = SccacheConfig {
            binary: fake_bin.clone(),
            cache_dir: None,
            max_size: "10G".into(),
            force_read_only: false,
            remote: Some(SccacheRemoteConfig {
                endpoint: "http://127.0.0.1:8080/cache/sccache".into(),
                bearer_token: Some(token.clone()),
                key_prefix: Some("rust/v1".into()),
            }),
            persistent_daemon: false,
        };
        let step = mk_step(
            "check-env",
            vec![
                "sh",
                "-c",
                &format!(
                    "printf '%s|%s|%s|%s' \"${{RUSTC_WRAPPER:-none}}\" \"${{SCCACHE_WEBDAV_TOKEN:-hidden}}\" \"${{SCCACHE_SERVER_UDS:-none}}\" '{token}'"
                ),
            ],
        );
        let rw_ctx = StepDispatchContext {
            repo_id: "fike/sumex".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let per_step_runner =
            LocalIsolatedRunner::with_extra_env(BTreeMap::new()).with_sccache(per_step_cfg);
        let out_ps = per_step_runner
            .execute_step_with_context(ws.path(), &step, &rw_ctx)
            .await
            .unwrap();
        assert_eq!(out_ps.exit_code, 0);
        let stdout_ps = String::from_utf8_lossy(&out_ps.stdout);
        assert!(stdout_ps.contains("|hidden|"));
        assert!(stdout_ps.contains("[REDACTED_BY_SUMEX]"));
        assert!(!stdout_ps.contains(&token));
        let rw_log_ps = std::fs::read_to_string(state_dir.join("started-READ_WRITE.log")).unwrap();
        // Issue #403: remote WebDAV goes through the loopback host proxy; SCCACHE_WEBDAV_TOKEN
        // and raw key prefix must never enter the sccache daemon environment.
        assert!(
            rw_log_ps.contains("|http://127.0.0.1:"),
            "expected loopback proxy endpoint in daemon log, got: {rw_log_ps}"
        );
        assert!(
            rw_log_ps.contains("||true"),
            "expected empty token and key prefix with disable_create_dir=true, got: {rw_log_ps}"
        );
        assert!(
            !rw_log_ps.contains(&token),
            "SCCACHE_WEBDAV_TOKEN must never enter sccache daemon env"
        );

        // Reset log before testing persistent daemon pool.
        std::fs::remove_file(state_dir.join("started-READ_WRITE.log")).unwrap();
        std::fs::remove_file(state_dir.join("stats-RW")).unwrap();

        // 2. Persistent daemon reuses RW PID/socket, reports non-cumulative deltas, isolates RO,
        //    and auto-restarts if the RW daemon dies.
        let persistent_cfg = SccacheConfig {
            binary: fake_bin,
            cache_dir: None,
            max_size: "10G".into(),
            force_read_only: false,
            remote: Some(SccacheRemoteConfig {
                endpoint: "http://127.0.0.1:8080/cache/sccache/".into(),
                bearer_token: Some(token),
                key_prefix: Some("rust/v1".into()),
            }),
            persistent_daemon: true,
        };
        let persistent_runner =
            LocalIsolatedRunner::with_extra_env(BTreeMap::new()).with_sccache(persistent_cfg);
        let sock_step = mk_step(
            "print-uds",
            vec![
                "sh",
                "-c",
                "printf '%s|%s' \"${SCCACHE_SERVER_UDS:-none}\" \"${SCCACHE_WEBDAV_TOKEN:-hidden}\"",
            ],
        );
        let out1 = persistent_runner
            .execute_step_with_context(ws.path(), &sock_step, &rw_ctx)
            .await
            .unwrap();
        assert_eq!(out1.compiler_cache_hits, 3);
        assert_eq!(out1.compiler_cache_misses, 1);
        let s1 = String::from_utf8_lossy(&out1.stdout).into_owned();
        assert!(s1.contains("sxsc-rw-") && s1.ends_with("|hidden"));

        let out2 = persistent_runner
            .execute_step_with_context(ws.path(), &sock_step, &rw_ctx)
            .await
            .unwrap();
        assert_eq!(out2.compiler_cache_hits, 4);
        assert_eq!(out2.compiler_cache_misses, 1);
        assert_eq!(String::from_utf8_lossy(&out2.stdout), s1);

        let ro_ctx = StepDispatchContext {
            repo_id: "fike/sumex".into(),
            risk_level: "HIGH".into(),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let out_ro = persistent_runner
            .execute_step_with_context(ws.path(), &sock_step, &ro_ctx)
            .await
            .unwrap();
        assert_eq!(out_ro.compiler_cache_hits, 2);
        assert_eq!(out_ro.compiler_cache_misses, 1);
        let s_ro = String::from_utf8_lossy(&out_ro.stdout).into_owned();
        assert!(s_ro.contains("sxsc-ro-") && s_ro.ends_with("|hidden"));
        assert_ne!(s_ro, s1);

        let rw_lines: Vec<String> =
            std::fs::read_to_string(state_dir.join("started-READ_WRITE.log"))
                .unwrap()
                .lines()
                .map(String::from)
                .collect();
        assert_eq!(rw_lines.len(), 1, "RW daemon must be reused across steps");
        let rw_pid: i32 = rw_lines[0].split('|').next().unwrap().parse().unwrap();
        // Simulate daemon crash -> next step must respawn a fresh healthy RW daemon.
        // SAFETY: `rw_pid` is the live PID of our test's fake sccache daemon.
        unsafe {
            libc::kill(rw_pid, libc::SIGKILL);
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        let out3 = persistent_runner
            .execute_step_with_context(ws.path(), &sock_step, &rw_ctx)
            .await
            .unwrap();
        assert_eq!(out3.exit_code, 0);
        assert_ne!(String::from_utf8_lossy(&out3.stdout), s1);
        let rw_lines_after: Vec<String> =
            std::fs::read_to_string(state_dir.join("started-READ_WRITE.log"))
                .unwrap()
                .lines()
                .map(String::from)
                .collect();
        assert_eq!(rw_lines_after.len(), 2, "crashed RW daemon must respawn");
        let ro_lines: Vec<String> =
            std::fs::read_to_string(state_dir.join("started-READ_ONLY.log"))
                .unwrap()
                .lines()
                .map(String::from)
                .collect();
        assert_eq!(ro_lines.len(), 1, "RO daemon must stay isolated");
        // Drop cleans up persistent daemon process groups automatically.
        drop(persistent_runner);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_361_sccache_health_probe_retries_transient_blip_and_detects_exit() {
        let dir = tempfile::tempdir().unwrap();
        let ok_sock = dir.path().join("ok.sock");
        let _ok_listener = tokio::net::UnixListener::bind(&ok_sock).unwrap();

        // 1. Immediate healthy connect.
        assert!(
            probe_sccache_socket_with_retries(
                &ok_sock,
                3,
                Duration::from_millis(100),
                Duration::from_millis(10),
                || true,
            )
            .await
        );

        // 2. Dead child short-circuits immediately even when socket exists.
        let mut alive_calls = 0usize;
        assert!(
            !probe_sccache_socket_with_retries(
                &ok_sock,
                3,
                Duration::from_millis(100),
                Duration::from_millis(10),
                || {
                    alive_calls += 1;
                    false
                },
            )
            .await
        );
        assert_eq!(alive_calls, 1);

        // 3. Transient blip recovers when listener binds before retries exhaust.
        let delayed_sock = dir.path().join("delayed.sock");
        let delayed_bg = delayed_sock.clone();
        let binder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            tokio::net::UnixListener::bind(&delayed_bg).unwrap()
        });
        assert!(
            probe_sccache_socket_with_retries(
                &delayed_sock,
                6,
                Duration::from_millis(100),
                Duration::from_millis(20),
                || true,
            )
            .await
        );
        let _kept_delayed = binder.await.unwrap();

        // 4. Exhausted retries return false on unbound socket.
        let missing_sock = dir.path().join("missing.sock");
        assert!(
            !probe_sccache_socket_with_retries(
                &missing_sock,
                2,
                Duration::from_millis(50),
                Duration::from_millis(5),
                || true,
            )
            .await
        );

        // 5. Direct PersistentSccacheDaemon::is_healthy().await on live vs exited child.
        let daemon_sock_dir = tempfile::tempdir().unwrap();
        let daemon_sock = daemon_sock_dir.path().join("d.sock");
        let live_child = Command::new("sleep").arg("30").spawn().unwrap();
        let pg_guard = crate::process::ProcessGroupGuard::new(live_child.id());
        let mut live_daemon = PersistentSccacheDaemon {
            bin: PathBuf::from("sccache"),
            _sock_dir: daemon_sock_dir,
            sock_path: daemon_sock.clone(),
            path_env: None,
            pg_guard,
            _tracked_child: None,
            _proxy: None,
            child: live_child,
            last_reported: SccacheStats::default(),
        };
        let d_bg = daemon_sock.clone();
        let d_binder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            tokio::net::UnixListener::bind(&d_bg).unwrap()
        });
        assert!(
            live_daemon.is_healthy().await,
            "live daemon must survive transient socket connect blip"
        );
        let _d_listener = d_binder.await.unwrap();
        let _ = live_daemon.child.kill().await;
        let _ = live_daemon.child.wait().await;
        assert!(
            !live_daemon.is_healthy().await,
            "exited daemon must report unhealthy"
        );
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn single_attempt_sccache_probe_does_not_sleep_after_final_failure() {
        let dir = tempfile::tempdir().unwrap();
        let missing_sock = dir.path().join("missing.sock");
        let start_one = tokio::time::Instant::now();
        assert!(
            !probe_sccache_socket_with_retries(
                &missing_sock,
                1,
                Duration::from_millis(50),
                Duration::from_secs(10),
                || true,
            )
            .await
        );
        assert!(
            start_one.elapsed() < Duration::from_secs(1),
            "single-attempt probe must not sleep after the final failed attempt (elapsed={:?})",
            start_one.elapsed()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_419_python_mock_sccache_server_exits_on_parent_sigkill_and_deadline() {
        // 1. SIGKILL parent -> mock python3 server exits automatically (no orphan left behind).
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("pdeath.sock");
        let pid_file = dir.path().join("mock.pid");
        let py_bin = if Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            "python3"
        };
        let py_long = mock_sccache_python_uds_snippet(60);
        let mut parent = Command::new("sh")
            .args([
                "-c",
                "\"$1\" -c \"$2\" &\necho $! > \"$3\"\nwait\n",
                "_",
                py_bin,
                &py_long,
            ])
            .arg(&pid_file)
            .env("SCCACHE_SERVER_UDS", &sock)
            .spawn()
            .unwrap();
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while (!sock.exists() || !pid_file.exists()) && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(sock.exists(), "mock socket did not appear");
        let mock_pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(mock_pid > 1);

        // Send SIGKILL directly to the parent `sh`, NOT the mock `python3`.
        let _ = parent.kill().await;
        let _ = parent.wait().await;

        let exit_deadline = Instant::now() + Duration::from_secs(3);
        let mut exited = false;
        while Instant::now() < exit_deadline {
            let alive = if cfg!(target_os = "linux") {
                std::fs::read_to_string(format!("/proc/{mock_pid}/stat"))
                    .is_ok_and(|s| crate::parse_proc_stat_state(&s) != Some('Z'))
            } else {
                // SAFETY: signal 0 only probes process liveness.
                unsafe { libc::kill(mock_pid as libc::pid_t, 0) == 0 }
            };
            if !alive {
                exited = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !exited {
            // SAFETY: clean up leaked test fixture before failing assertion.
            unsafe {
                let _ = libc::kill(mock_pid as libc::pid_t, libc::SIGKILL);
            }
        }
        assert!(
            exited,
            "python3 mock sccache server pid {mock_pid} survived parent SIGKILL"
        );

        // 2. Hard deadline exits cleanly even while parent stays alive and socket stays present.
        let sock_dl = dir.path().join("deadline.sock");
        let py_short = mock_sccache_python_uds_snippet(1);
        let t0 = Instant::now();
        let status = tokio::time::timeout(
            Duration::from_secs(4),
            Command::new(py_bin)
                .args(["-c", &py_short])
                .env("SCCACHE_SERVER_UDS", &sock_dl)
                .status(),
        )
        .await
        .expect("python3 mock sccache server ignored hard deadline")
        .unwrap();
        assert!(status.success(), "mock exited with {status}");
        assert!(t0.elapsed() >= Duration::from_millis(900));
    }

    #[tokio::test]
    async fn issue_403_webdav_proxy_enforces_nonce_read_only_repo_prefix_and_sandbox_policies() {
        let token = format!("cc_{}", "t".repeat(24));
        let expected_auth = format!("Bearer {token}");
        let expected_scope = crate::cargo_slots::derive_repo_scope_for_id("org/repo");

        // 1. Minimal mock upstream HTTP/1.1 WebDAV server recording method, path, auth, and body.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(tokio::sync::Mutex::new(Vec::<(
            String,
            String,
            Option<String>,
            Vec<u8>,
        )>::new()));
        let rec_srv = Arc::clone(&recorded);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let rec = Arc::clone(&rec_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = std::str::from_utf8(&buf[..head_end]).unwrap();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap();
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap().to_string();
                    let path = parts.next().unwrap().to_string();
                    let mut auth = None;
                    let mut cl = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("authorization") {
                                auth = Some(v.trim().to_string());
                            } else if k.eq_ignore_ascii_case("content-length") {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = buf.split_off(head_end + 4);
                    while body.len() < cl {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(cl);
                    rec.lock().await.push((method, path, auth, body));
                    let resp_body = b"cached-ok";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(resp_body).await;
                    let _ = s.flush().await;
                });
            }
        });

        let remote = SccacheRemoteConfig {
            endpoint: format!("http://127.0.0.1:{upstream_port}/cache/sccache"),
            bearer_token: Some(token.clone()),
            key_prefix: Some("rust/v1".into()),
        };

        // 2. Read-write proxy injects bearer token + repo-scoped prefix, blocks bad nonce and "..".
        let rw_proxy = SccacheWebDavProxy::start(&remote, false, "org/repo")
            .await
            .unwrap();
        let rw_base = rw_proxy.local_endpoint();
        let client = reqwest::Client::new();

        let bad_nonce_resp = client
            .get(format!(
                "http://127.0.0.1:{}/wrongnonce/ab/obj",
                rw_proxy.port()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_nonce_resp.status().as_u16(), 403);

        // Send raw wire request so reqwest's client-side URL normalizer does not collapse `..`.
        let mut raw_stream = TcpStream::connect(("127.0.0.1", rw_proxy.port()))
            .await
            .unwrap();
        let raw_req = format!(
            "GET /{}/ab/../secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            rw_proxy.session_nonce
        );
        raw_stream.write_all(raw_req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        raw_stream.read_to_end(&mut raw_resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&raw_resp).starts_with("HTTP/1.1 400 "),
            "expected 400 on raw path traversal, got: {}",
            String::from_utf8_lossy(&raw_resp)
        );

        let put_resp = client
            .put(format!("{rw_base}/ab/obj1"))
            .body("payload-1")
            .send()
            .await
            .unwrap();
        assert_eq!(put_resp.status().as_u16(), 200);

        let get_resp = client
            .get(format!("{rw_base}/ab/obj1"))
            .send()
            .await
            .unwrap();
        assert_eq!(get_resp.status().as_u16(), 200);
        assert_eq!(get_resp.text().await.unwrap(), "cached-ok");

        {
            let seen = recorded.lock().await;
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0].0, "PUT");
            assert_eq!(
                seen[0].1,
                format!("/cache/sccache/rust/v1/{expected_scope}/ab/obj1")
            );
            assert_eq!(seen[0].2.as_deref(), Some(expected_auth.as_str()));
            assert_eq!(seen[0].3, b"payload-1");
            assert_eq!(seen[1].0, "GET");
            assert_eq!(seen[1].2.as_deref(), Some(expected_auth.as_str()));
        }
        drop(rw_proxy);

        // 3. Read-only proxy blocks PUT/MKCOL with 403 without hitting upstream.
        let ro_proxy = SccacheWebDavProxy::start(&remote, true, "org/repo")
            .await
            .unwrap();
        let ro_base = ro_proxy.local_endpoint();
        let ro_put = client
            .put(format!("{ro_base}/ab/obj2"))
            .body("nope")
            .send()
            .await
            .unwrap();
        assert_eq!(ro_put.status().as_u16(), 403);
        let ro_mkcol = client
            .request(reqwest::Method::from_bytes(b"MKCOL").unwrap(), ro_base)
            .send()
            .await
            .unwrap();
        assert_eq!(ro_mkcol.status().as_u16(), 403);
        assert_eq!(recorded.lock().await.len(), 2);
        drop(ro_proxy);

        // 4. Sandbox policy guards: strict persistent_daemon and strict remote+isolate_network fail closed.
        let fake_dir = tempfile::tempdir().unwrap();
        let fake_bin = fake_dir.path().join("fake-sccache");
        std::fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        let pool = Arc::new(SccacheDaemonPool::default());
        let step = mk_step("sb-check", vec!["true"]);
        let ctx = StepDispatchContext {
            repo_id: "org/repo".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let persistent_cfg = SccacheConfig {
            binary: fake_bin.clone(),
            cache_dir: None,
            max_size: "1G".into(),
            force_read_only: false,
            remote: Some(remote.clone()),
            persistent_daemon: true,
        };
        let mut scoped_env = BTreeMap::new();
        let err_p = prepare_sccache_session(
            Some(&persistent_cfg),
            &pool,
            &KernelSandboxConfig::strict(),
            &step,
            &ctx,
            &mut scoped_env,
        )
        .await;
        assert!(matches!(err_p, Err(RunnerError::Sandbox(_))));

        let mut iso_net_strict = KernelSandboxConfig::strict();
        iso_net_strict.isolate_network = true;
        let per_step_remote = SccacheConfig {
            persistent_daemon: false,
            ..persistent_cfg.clone()
        };
        let err_n = prepare_sccache_session(
            Some(&per_step_remote),
            &pool,
            &iso_net_strict,
            &step,
            &ctx,
            &mut scoped_env,
        )
        .await;
        assert!(matches!(err_n, Err(RunnerError::Sandbox(_))));

        let mut iso_net_best = KernelSandboxConfig::best_effort();
        iso_net_best.isolate_network = true;
        assert!(
            prepare_sccache_session(
                Some(&per_step_remote),
                &pool,
                &iso_net_best,
                &step,
                &ctx,
                &mut scoped_env,
            )
            .await
            .unwrap()
            .is_none()
        );

        // Best-effort persistent_daemon downgrades cleanly to sandboxed PerStep.
        let downgraded = prepare_sccache_session(
            Some(&persistent_cfg),
            &pool,
            &KernelSandboxConfig::best_effort(),
            &step,
            &ctx,
            &mut scoped_env,
        )
        .await
        .unwrap()
        .expect("should downgrade to PerStep");
        assert!(matches!(
            downgraded.mode,
            SccacheRuntimeMode::PerStep {
                apply_step_sandbox: true,
                proxy: Some(_),
                ..
            }
        ));

        srv_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn per_step_sandboxed_sccache_daemon_uses_private_step_tmpdir_under_landlock() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let probe_file = ws.path().join("daemon-tmpdir.txt");
        let fake_bin = tmp.path().join("sccache-tmpdir-probe");
        let py_snippet = mock_sccache_python_uds_snippet(30);
        let script = format!(
            r#"#!/bin/sh
if [ "${{SCCACHE_START_SERVER:-0}}" = "1" ]; then
  probe_dir="${{TMPDIR:-/tmp}}/sccache-probe-$$"
  mkdir "$probe_dir" && rmdir "$probe_dir" || exit 1
  printf '%s' "${{TMPDIR:-}}" > '{probe}'
  PY=/usr/bin/python3
  [ -x "$PY" ] || PY=python3
  exec "$PY" -c '{py_snippet}'
fi
if [ "${{1:-}}" = "--stop-server" ]; then
  rm -f "${{SCCACHE_SERVER_UDS}}"
  exit 0
fi
exit 0
"#,
            probe = probe_file.display()
        );
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = SccacheConfig {
            binary: fake_bin,
            cache_dir: Some(cache_dir),
            max_size: "1G".into(),
            force_read_only: false,
            remote: None,
            persistent_daemon: false,
        };
        let step = mk_step(
            "sccache-tmpdir",
            vec!["sh", "-ec", "test -n \"${RUSTC_WRAPPER:-}\""],
        );
        let ctx = StepDispatchContext {
            repo_id: "fike/sumex".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let runner =
            LocalIsolatedRunner::with_sandbox(KernelSandboxConfig::best_effort()).with_sccache(cfg);
        let out = runner
            .execute_step_with_context(ws.path(), &step, &ctx)
            .await
            .unwrap();
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let recorded = std::fs::read_to_string(&probe_file)
            .expect("daemon must write TMPDIR probe inside writable workspace");
        assert!(
            recorded.contains("sumex-sandbox-tmp-"),
            "expected private step TMPDIR for sandboxed sccache daemon, got {recorded:?}"
        );
    }
}
