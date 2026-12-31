// SPDX-License-Identifier: Apache-2.0

use crate::engine::pb;
use anyhow::{Context, Result};
use std::collections::VecDeque;
use std::time::Duration;
use tonic::transport::{ClientTlsConfig, Endpoint};
use tonic::{Request, Status};

pub const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_FETCH_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
pub(super) const MAX_SINGLE_FETCH_BLOB_BYTES: usize = MAX_GRPC_MESSAGE_BYTES - 1024 * 1024;
pub(super) const MAX_FETCH_REQUEST_BYTES: usize = 1024 * 1024;
pub(super) const GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const GRPC_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
pub(super) const GRPC_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
pub(super) const GRPC_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const REGISTRY_RPC_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const FETCH_BLOBS_RPC_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const PING_RPC_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const DEFAULT_EXECUTE_RPC_OVERHEAD: Duration = Duration::from_secs(90);
pub(super) const MAX_EXECUTE_RPC_TIMEOUT: Duration = Duration::from_secs(3690);
/// Maximum remote step `timeout_ms` accepted by Pool A / Pool B gRPC runners (`3_600_000 ms` = 1h).
pub const MAX_REMOTE_STEP_TIMEOUT_MS: u64 = 3_600_000;
pub const GRPC_SERVER_RPC_TIMEOUT: Duration = Duration::from_secs(3780);
pub(super) const MIN_EXECUTE_RPC_TIMEOUT: Duration = Duration::from_millis(50);
pub const DEFAULT_CLUSTER_NO_WORKER_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_CLUSTER_QUEUE_TIMEOUT_SECS: u64 = 1800;
pub const DEFAULT_K8S_CLAIM_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_K8S_MAX_CONCURRENT_CLAIMS: usize = 2;
pub const DEFAULT_K8S_MAX_CLAIMS_PER_RUN: usize = 1;

/// Applies bounded connect/RPC timeouts and TCP/HTTP2 keepalive defaults to a Tonic `Endpoint`.
pub fn apply_grpc_endpoint_defaults(endpoint: Endpoint, rpc_timeout: Duration) -> Endpoint {
    endpoint
        .connect_timeout(GRPC_CONNECT_TIMEOUT)
        .timeout(rpc_timeout)
        .tcp_keepalive(Some(GRPC_TCP_KEEPALIVE))
        .http2_keep_alive_interval(GRPC_HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(GRPC_HTTP2_KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
}

pub(super) const MAX_CONTROL_PLANE_CLIENTS: usize = 16;

/// Validates a Kubernetes RFC 1123 DNS label (`namespace`, `warm_pool`, `sandbox.name`).
pub fn validate_k8s_dns_label(value: &str, field: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        anyhow::bail!("invalid Kubernetes {field} '{value}': must be 1..=63 characters");
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !bytes.first().copied().is_some_and(is_alnum) || !bytes.last().copied().is_some_and(is_alnum)
    {
        anyhow::bail!("invalid Kubernetes {field} '{value}': must start and end with [a-z0-9]");
    }
    if !bytes.iter().all(|&b| is_alnum(b) || b == b'-') {
        anyhow::bail!(
            "invalid Kubernetes {field} '{value}': must contain only lowercase [a-z0-9-]"
        );
    }
    Ok(())
}

pub(super) fn is_loopback_host(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url_host) => match url_host.to_string().as_str() {
            "localhost" | "LOCALHOST" => true,
            raw => {
                let unbracketed = raw
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(raw);
                unbracketed
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            }
        },
        None => false,
    }
}

/// Validates `--k8s-api-url`: requires `https://` (or loopback-only `http://`), no userinfo/query/fragment.
pub fn validate_k8s_api_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .with_context(|| format!("invalid Kubernetes API URL '{trimmed}'"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("Kubernetes API URL must not contain userinfo credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("Kubernetes API URL must not contain query parameters or fragments");
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("Kubernetes API URL must include a host");
    }
    match parsed.scheme() {
        "https" => Ok(trimmed.trim_end_matches('/').to_string()),
        "http" if is_loopback_host(&parsed) => Ok(trimmed.trim_end_matches('/').to_string()),
        "http" => anyhow::bail!(
            "refusing plaintext http:// Kubernetes API URL '{trimmed}' for non-loopback host; use https://"
        ),
        other => anyhow::bail!("unsupported Kubernetes API URL scheme '{other}' (expected https)"),
    }
}

/// Validates a gRPC endpoint URL (`http://` or `https://`, or strictly `https://` when TLS is required).
pub fn validate_grpc_endpoint_url(raw: &str, require_tls: bool) -> Result<String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .with_context(|| format!("invalid gRPC endpoint URL '{trimmed}'"))?;
    let scheme = parsed.scheme();
    if require_tls {
        if scheme != "https" {
            anyhow::bail!("gRPC endpoint '{trimmed}' must use https:// when TLS is enabled");
        }
    } else if scheme != "http" && scheme != "https" {
        anyhow::bail!("unsupported gRPC endpoint scheme '{scheme}' (expected http or https)");
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("gRPC endpoint '{trimmed}' must include a host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("gRPC endpoint '{trimmed}' must not contain userinfo credentials");
    }
    if parsed.path() != "" && parsed.path() != "/" {
        anyhow::bail!("gRPC endpoint '{trimmed}' must not contain a URL path");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("gRPC endpoint '{trimmed}' must not contain query parameters or fragments");
    }
    Ok(trimmed.to_string())
}

pub(super) fn normalize_endpoint_origin(
    raw: &str,
    require_tls: bool,
) -> Result<(String, String, u16)> {
    let clean = validate_grpc_endpoint_url(raw, require_tls)?;
    let parsed = reqwest::Url::parse(&clean)
        .with_context(|| format!("invalid gRPC endpoint URL '{clean}'"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("gRPC endpoint '{clean}' missing host"))?
        .to_ascii_lowercase();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("gRPC endpoint '{clean}' missing port"))?;
    Ok((parsed.scheme().to_ascii_lowercase(), host, port))
}

/// Validates that `pod_ip` is a literal IPv4 or IPv6 address (never a hostname/URL/userinfo).
pub fn validate_pod_ip(raw: &str) -> Result<std::net::IpAddr> {
    raw.trim()
        .parse::<std::net::IpAddr>()
        .with_context(|| format!("invalid Kubernetes pod IP '{raw}'"))
}

/// Applies hardened timeout, keepalive, and per-connection concurrency limits to Tonic gRPC servers.
pub fn apply_grpc_server_defaults(builder: tonic::transport::Server) -> tonic::transport::Server {
    builder
        .timeout(GRPC_SERVER_RPC_TIMEOUT)
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .http2_keepalive_timeout(Some(Duration::from_secs(10)))
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .concurrency_limit_per_connection(64)
}

/// Configures a Tonic gRPC `Endpoint` with bounded connect/RPC timeouts and TCP/HTTP2 keepalive.
pub fn configure_grpc_endpoint(
    endpoint: &str,
    rpc_timeout: Duration,
) -> std::result::Result<Endpoint, tonic::transport::Error> {
    Ok(apply_grpc_endpoint_defaults(
        Endpoint::from_shared(endpoint.to_string())?,
        rpc_timeout,
    ))
}

/// Configures a Tonic gRPC `Endpoint` with bounded timeouts/keepalive and optional TLS / mTLS.
pub fn configure_grpc_endpoint_with_tls(
    endpoint: &str,
    rpc_timeout: Duration,
    client_tls: Option<&ClientTlsConfig>,
) -> Result<Endpoint> {
    crate::tls::enforce_tls_endpoint_scheme(endpoint, client_tls.is_some())?;
    let mut ep = apply_grpc_endpoint_defaults(
        Endpoint::from_shared(endpoint.to_string())
            .with_context(|| format!("invalid gRPC endpoint '{endpoint}'"))?,
        rpc_timeout,
    );
    if let Some(tls) = client_tls {
        ep = ep
            .tls_config(tls.clone())
            .with_context(|| format!("apply gRPC TLS config for '{endpoint}'"))?;
    }
    Ok(ep)
}

pub(super) fn compute_execute_rpc_timeout(step_timeout_ms: u64, overhead: Duration) -> Duration {
    let max_ms = MAX_EXECUTE_RPC_TIMEOUT.as_millis() as u64;
    let step_dur = Duration::from_millis(step_timeout_ms.min(max_ms));
    step_dur
        .saturating_add(overhead)
        .clamp(MIN_EXECUTE_RPC_TIMEOUT, MAX_EXECUTE_RPC_TIMEOUT)
}

/// Fails fast when a step requests a `timeout_ms` beyond the remote gRPC RPC ceiling.
pub(super) fn validate_remote_step_timeout(
    step_id: &str,
    timeout_ms: u64,
    overhead: Duration,
) -> std::result::Result<(), sumex_runner::RunnerError> {
    let max_ms = u64::try_from(MAX_EXECUTE_RPC_TIMEOUT.saturating_sub(overhead).as_millis())
        .unwrap_or(u64::MAX);
    if timeout_ms > max_ms {
        return Err(sumex_runner::RunnerError::Remote(format!(
            "step '{step_id}' timeout_ms ({timeout_ms}ms) exceeds maximum remote gRPC step timeout ({max_ms}ms); reduce resources.timeout_ms or run on a local/overlay/firecracker runner"
        )));
    }
    Ok(())
}

pub(super) fn format_remote_step_rpc_error(
    pool_label: &str,
    worker_label: &str,
    step_id: &str,
    step_timeout_ms: u64,
    rpc_timeout: Duration,
    status: &Status,
) -> sumex_runner::RunnerError {
    let msg = status.message().trim();
    if status.code() == tonic::Code::DeadlineExceeded || msg.eq_ignore_ascii_case("Timeout expired")
    {
        if msg.contains("timed out after") {
            return sumex_runner::RunnerError::Remote(format!(
                "{pool_label} worker '{worker_label}': {msg}"
            ));
        }
        return sumex_runner::RunnerError::Remote(format!(
            "{pool_label} worker '{worker_label}': step '{step_id}' exceeded gRPC RPC timeout ({}ms; step timeout_ms={step_timeout_ms}): {msg}",
            rpc_timeout.as_millis()
        ));
    }
    sumex_runner::RunnerError::Remote(format!("{pool_label} worker '{worker_label}': {msg}"))
}

/// Formats a gRPC endpoint URL (`http(s)://<host>:<port>`), bracketing IPv6 literals.
pub fn format_grpc_endpoint(host_or_ip: &str, port: u16, tls_enabled: bool) -> String {
    let scheme = if tls_enabled { "https" } else { "http" };
    let trimmed = host_or_ip.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        let addr = std::net::SocketAddr::new(ip, port);
        return format!("{scheme}://{addr}");
    }
    if unbracketed.contains(':') {
        format!("{scheme}://[{unbracketed}]:{port}")
    } else {
        format!("{scheme}://{unbracketed}:{port}")
    }
}

/// Formats an HTTP endpoint URL (`http://<host>:<port>`), bracketing IPv6 literals.
pub fn format_http_endpoint(host_or_ip: &str, port: u16) -> String {
    format_grpc_endpoint(host_or_ip, port, false)
}

/// Formats a gRPC endpoint URL from a bound `SocketAddr`, mapping unspecified
/// `0.0.0.0` / `::` addresses to loopback (`127.0.0.1` / `[::1]`) and bracketing IPv6.
pub fn socket_addr_to_grpc_endpoint(addr: std::net::SocketAddr, tls_enabled: bool) -> String {
    let scheme = if tls_enabled { "https" } else { "http" };
    let resolved = match addr {
        std::net::SocketAddr::V4(v4) if v4.ip().is_unspecified() => std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            v4.port(),
        ),
        std::net::SocketAddr::V6(v6) if v6.ip().is_unspecified() => std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            v6.port(),
        ),
        other => other,
    };
    format!("{scheme}://{resolved}")
}

/// Formats an HTTP endpoint URL from a bound `SocketAddr`, mapping unspecified
/// `0.0.0.0` / `::` addresses to loopback (`127.0.0.1` / `[::1]`) and bracketing IPv6.
pub fn socket_addr_to_http_endpoint(addr: std::net::SocketAddr) -> String {
    socket_addr_to_grpc_endpoint(addr, false)
}

pub(super) fn blob_chunk_wire_len(chunk: &pb::BlobChunk) -> usize {
    use prost::Message as _;
    let inner = chunk.encoded_len();
    1 + prost::length_delimiter_len(inner) + inner
}

pub(super) fn build_budgeted_digest_batch(
    remaining: &VecDeque<String>,
    workspace_token: &str,
    max_digests: usize,
    max_request_bytes: usize,
) -> Vec<String> {
    let base_overhead = 2 + workspace_token.len() + 16;
    let mut batch = Vec::with_capacity(max_digests.min(remaining.len()));
    let mut used_bytes = base_overhead;
    for digest in remaining.iter().take(max_digests) {
        let entry_bytes = 2 + digest.len();
        if !batch.is_empty() && used_bytes.saturating_add(entry_bytes) > max_request_bytes {
            break;
        }
        used_bytes = used_bytes.saturating_add(entry_bytes);
        batch.push(digest.clone());
    }
    batch
}

/// Consistent hash ring mapping `repo_id` onto preferred remote workers.
/// Attaches an `Authorization: Bearer <token>` header to an outgoing tonic `Request`.
pub fn with_bearer_auth<T>(msg: T, token: Option<&str>) -> Result<Request<T>, Status> {
    let mut req = Request::new(msg);
    if let Some(tok) = token {
        let header = format!("Bearer {tok}")
            .parse()
            .map_err(|e| Status::invalid_argument(format!("invalid bearer token metadata: {e}")))?;
        req.metadata_mut().insert("authorization", header);
    }
    Ok(req)
}

pub(super) fn check_grpc_bearer_auth<T>(
    expected: Option<&str>,
    req: &Request<T>,
) -> Result<(), Status> {
    let auth = req
        .metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok());
    if crate::engine::verify_bearer_token(expected, auth) {
        Ok(())
    } else {
        Err(Status::unauthenticated("invalid or missing bearer token"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_319_endpoint_constants_and_url_validation_boundaries() {
        assert_eq!(MAX_FETCH_RESPONSE_BYTES, 32 * 1024 * 1024);
        assert_eq!(MAX_SINGLE_FETCH_BLOB_BYTES, 63 * 1024 * 1024);
        assert_eq!(MAX_FETCH_REQUEST_BYTES, 1024 * 1024);

        assert!(validate_k8s_api_url("https://user@k8s.local").is_err());
        assert!(validate_k8s_api_url("https://:pass@k8s.local").is_err());

        assert_eq!(
            validate_grpc_endpoint_url("https://worker.local:50051", false).unwrap(),
            "https://worker.local:50051"
        );

        assert_eq!(
            socket_addr_to_grpc_endpoint("10.0.0.5:50051".parse().unwrap(), false),
            "http://10.0.0.5:50051"
        );
    }

    #[test]
    fn issue_319_build_budgeted_digest_batch_enforces_exact_budget() {
        let remaining: VecDeque<String> = ["aaaa", "bbbb", "cccc"]
            .into_iter()
            .map(String::from)
            .collect();

        // Always emits at least one digest even if smaller than overhead + entry.
        assert_eq!(
            build_budgeted_digest_batch(&remaining, "abcd", 10, 10),
            vec!["aaaa".to_string()]
        );
        // base_overhead = 2 + 4 + 16 = 22; entry_bytes = 2 + 4 = 6.
        // 2 items = 34 (exact fit); 3rd item would be 40 > 34 and 40 > 35.
        assert_eq!(
            build_budgeted_digest_batch(&remaining, "abcd", 10, 34),
            vec!["aaaa".to_string(), "bbbb".to_string()]
        );
        assert_eq!(
            build_budgeted_digest_batch(&remaining, "abcd", 10, 35),
            vec!["aaaa".to_string(), "bbbb".to_string()]
        );
    }
}
