// SPDX-License-Identifier: Apache-2.0

//! External database/storage branching hooks for declarative step services:
//! loopback Neon branch create/delete API client and Kubernetes `VolumeSnapshot` PVC manifests.

use super::molock::{exceeds_http_cap, parse_http_response};
use crate::RunnerError;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const BRANCH_HOOK_TIMEOUT: Duration = Duration::from_secs(5);

/// Parsed loopback HTTP endpoint allowed for in-process Neon branching API calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLoopbackUrl {
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

/// Active external database branch handle tracked for deterministic teardown.
#[derive(Debug, Clone)]
pub struct ExternalBranchHandle {
    pub provider: String,
    pub branch_id: String,
    pub database_url: Option<String>,
    api_base_url: String,
    project_id: String,
    api_key: Option<String>,
}

#[cfg(test)]
impl ExternalBranchHandle {
    pub(crate) fn for_test(branch_id: &str, database_url: Option<&str>) -> Self {
        Self::for_test_endpoint("http://127.0.0.1:9000", "p", branch_id, database_url)
    }

    pub(crate) fn for_test_endpoint(
        api_base_url: &str,
        project_id: &str,
        branch_id: &str,
        database_url: Option<&str>,
    ) -> Self {
        Self {
            provider: "neon".to_string(),
            branch_id: branch_id.to_string(),
            database_url: database_url.map(str::to_string),
            api_base_url: api_base_url.to_string(),
            project_id: project_id.to_string(),
            api_key: None,
        }
    }
}

/// Parses an `http://` URL restricted strictly to loopback hosts (`127.0.0.1`, `localhost`, `[::1]`)
/// with no userinfo, whitespace, or control characters.
pub fn parse_loopback_http_url(raw: &str) -> Result<ParsedLoopbackUrl, RunnerError> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RunnerError::ServiceFailed(
            "branch_hook api_base_url must not contain whitespace or control chars".into(),
        ));
    }
    let Some(rest) = raw.strip_prefix("http://") else {
        return Err(RunnerError::ServiceFailed(
            "branch_hook api_base_url must use loopback http:// for in-process requests".into(),
        ));
    };
    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (
            rest.get(..idx).unwrap_or(rest),
            rest.get(idx..).unwrap_or(""),
        ),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(RunnerError::ServiceFailed(
            "branch_hook api_base_url must not contain userinfo or empty host".into(),
        ));
    }
    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err(RunnerError::ServiceFailed(
                "branch_hook api_base_url has malformed IPv6 host".into(),
            ));
        };
        if tail.is_empty() {
            (ipv6, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (ipv6, Some(p))
        } else {
            return Err(RunnerError::ServiceFailed(
                "branch_hook api_base_url has malformed IPv6 port".into(),
            ));
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return Err(RunnerError::ServiceFailed(format!(
            "branch_hook api_base_url host '{host}' is not loopback"
        )));
    }
    let port = match port_str {
        None => 80,
        Some(p) => {
            let parsed = p.parse::<u16>().map_err(|_| {
                RunnerError::ServiceFailed("branch_hook api_base_url has invalid port".into())
            })?;
            if parsed == 0 {
                return Err(RunnerError::ServiceFailed(
                    "branch_hook api_base_url port must be non-zero".into(),
                ));
            }
            parsed
        }
    };
    let base_path = path_raw.trim_end_matches('/').to_string();
    Ok(ParsedLoopbackUrl {
        host: host.to_string(),
        port,
        base_path,
    })
}

/// Builds the Neon API create-branch relative path and JSON payload.
pub fn build_neon_create_branch_request(
    project_id: &str,
    parent_branch_id: Option<&str>,
    branch_name: &str,
) -> (String, Value) {
    let mut branch = serde_json::Map::new();
    branch.insert("name".to_string(), Value::String(branch_name.to_string()));
    if let Some(parent) = parent_branch_id {
        branch.insert("parent_id".to_string(), Value::String(parent.to_string()));
    }
    (
        format!("/projects/{project_id}/branches"),
        json!({ "branch": Value::Object(branch) }),
    )
}

/// Validates a Neon project or branch identifier to prevent path traversal or request-line injection.
pub fn validate_neon_identifier(field: &str, value: &str) -> Result<(), RunnerError> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value != "."
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(RunnerError::ServiceFailed(format!(
            "invalid neon {field} '{value}'"
        )));
    }
    Ok(())
}

/// Parses a comma- or whitespace-separated list of allowed loopback `branch_hook` API origins.
pub fn parse_allowed_branch_hook_origins(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Ensures `parsed` matches an explicitly allowlisted loopback `(host, port)` origin (fail-closed).
pub fn validate_branch_hook_origin(
    parsed: &ParsedLoopbackUrl,
    allowed_origins: &[String],
) -> Result<(), RunnerError> {
    if allowed_origins.is_empty() {
        return Err(RunnerError::ServiceFailed(
            "branch_hook api_base_url is not allowed: no SUMEX_NEON_ALLOWED_API_ORIGINS configured"
                .into(),
        ));
    }
    for entry in allowed_origins {
        let Ok(entry_parsed) = parse_loopback_http_url(entry.trim_end_matches('/')) else {
            continue;
        };
        if entry_parsed.base_path.is_empty()
            && entry_parsed.host == parsed.host
            && entry_parsed.port == parsed.port
        {
            return Ok(());
        }
    }
    Err(RunnerError::ServiceFailed(format!(
        "branch_hook api_base_url origin '{}' is not in allowed origins",
        format_host_header(parsed)
    )))
}

fn percent_decode_utf8(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_raw_url_password(url: &str) -> Option<&str> {
    let (_, after_scheme) = url.split_once("://")?;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..authority_end)?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    let (_, password) = userinfo.split_once(':')?;
    (!password.is_empty()).then_some(password)
}

/// Extracts a percent-decoded connection-URI password (any non-empty length) for redaction.
pub fn extract_url_password(url: &str) -> Option<String> {
    let raw = extract_raw_url_password(url)?;
    let decoded = percent_decode_utf8(raw);
    (!decoded.is_empty()).then_some(decoded)
}

/// Returns deduplicated non-empty raw and percent-decoded password forms for log redaction.
pub fn extract_url_password_redactions(url: &str) -> Vec<String> {
    let Some(raw) = extract_raw_url_password(url) else {
        return Vec::new();
    };
    let mut out = vec![raw.to_string()];
    let decoded = percent_decode_utf8(raw);
    if !decoded.is_empty() && decoded != raw {
        out.push(decoded);
    }
    out
}

/// Extracts `(branch_id, optional_connection_uri)` from a Neon create-branch JSON response.
pub fn parse_neon_create_branch_response(
    body: &str,
) -> Result<(String, Option<String>), RunnerError> {
    let val: Value = serde_json::from_str(body)
        .map_err(|e| RunnerError::ServiceFailed(format!("invalid neon branch JSON: {e}")))?;
    let branch_id = val
        .pointer("/branch/id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RunnerError::ServiceFailed("neon response missing branch.id".into()))?
        .to_string();
    validate_neon_identifier("branch_id", &branch_id)?;
    let db_url = val
        .pointer("/connection_uris/0/connection_uri")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((branch_id, db_url))
}

/// Builds the Neon API delete-branch relative path.
pub fn build_neon_delete_branch_path(project_id: &str, branch_id: &str) -> String {
    format!("/projects/{project_id}/branches/{branch_id}")
}

fn sanitize_header(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn format_host_header(parsed: &ParsedLoopbackUrl) -> String {
    if parsed.host == "::1" {
        format!("[::1]:{}", parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    }
}

async fn send_loopback_json_request(
    parsed: &ParsedLoopbackUrl,
    method: &str,
    path: &str,
    body: Option<&Value>,
    api_key: Option<&str>,
) -> Result<(u16, String), RunnerError> {
    let ip = if parsed.host == "::1" {
        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    let addr = SocketAddr::new(ip, parsed.port);
    let mut stream = tokio::time::timeout(BRANCH_HOOK_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| RunnerError::ServiceFailed("branch_hook TCP connect timed out".into()))?
        .map_err(|e| RunnerError::ServiceFailed(format!("branch_hook TCP connect failed: {e}")))?;

    let full_path = format!("{}{}", parsed.base_path, path);
    let host_header = format_host_header(parsed);
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n",
        sanitize_header(&full_path)
    );
    if let Some(key) = api_key {
        req.push_str(&format!(
            "Authorization: Bearer {}\r\n",
            sanitize_header(key)
        ));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    if body.is_some() {
        req.push_str(&payload);
    }

    tokio::time::timeout(BRANCH_HOOK_TIMEOUT, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| RunnerError::ServiceFailed("branch_hook write timed out".into()))?
        .map_err(|e| RunnerError::ServiceFailed(format!("branch_hook write failed: {e}")))?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(BRANCH_HOOK_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| RunnerError::ServiceFailed("branch_hook read timed out".into()))?
            .map_err(|e| RunnerError::ServiceFailed(format!("branch_hook read failed: {e}")))?;
        if n == 0 {
            break;
        }
        if exceeds_http_cap(buf.len(), n) {
            return Err(RunnerError::ServiceFailed(
                "branch_hook response exceeded 64 KiB cap".into(),
            ));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    let resp = parse_http_response(&buf).map_err(|e| RunnerError::ServiceFailed(e.to_string()))?;
    Ok((resp.status, resp.body))
}

/// Provisions an ephemeral Neon database branch via an allowlisted loopback HTTP API endpoint.
pub async fn provision_neon_branch(
    project_id: &str,
    parent_branch_id: Option<&str>,
    api_base_url: &str,
    branch_name: &str,
    api_key: Option<&str>,
    allowed_origins: &[String],
) -> Result<ExternalBranchHandle, RunnerError> {
    validate_neon_identifier("project_id", project_id)?;
    if let Some(parent) = parent_branch_id {
        validate_neon_identifier("parent_branch_id", parent)?;
    }
    let parsed = parse_loopback_http_url(api_base_url)?;
    validate_branch_hook_origin(&parsed, allowed_origins)?;
    let (path, payload) =
        build_neon_create_branch_request(project_id, parent_branch_id, branch_name);
    let (status, body) =
        send_loopback_json_request(&parsed, "POST", &path, Some(&payload), api_key).await?;
    if !(200..=299).contains(&status) {
        return Err(RunnerError::ServiceFailed(format!(
            "neon branch create failed with HTTP {status}: {body}"
        )));
    }
    let (branch_id, database_url) = parse_neon_create_branch_response(&body)?;
    Ok(ExternalBranchHandle {
        provider: "neon".to_string(),
        branch_id,
        database_url,
        api_base_url: api_base_url.to_string(),
        project_id: project_id.to_string(),
        api_key: api_key.map(str::to_string),
    })
}

/// Deletes an ephemeral Neon database branch previously created by [`provision_neon_branch`].
pub async fn teardown_neon_branch(handle: &ExternalBranchHandle) -> Result<(), RunnerError> {
    validate_neon_identifier("project_id", &handle.project_id)?;
    validate_neon_identifier("branch_id", &handle.branch_id)?;
    let parsed = parse_loopback_http_url(&handle.api_base_url)?;
    let path = build_neon_delete_branch_path(&handle.project_id, &handle.branch_id);
    let (status, body) =
        send_loopback_json_request(&parsed, "DELETE", &path, None, handle.api_key.as_deref())
            .await?;
    if (200..=299).contains(&status) || status == 404 {
        Ok(())
    } else {
        Err(RunnerError::ServiceFailed(format!(
            "neon branch delete failed with HTTP {status}: {body}"
        )))
    }
}

/// Builds a Kubernetes `PersistentVolumeClaim` manifest cloned from a CSI `VolumeSnapshot`.
pub fn build_k8s_volume_snapshot_pvc_manifest(
    claim_name: &str,
    snapshot_class: &str,
    source_snapshot: &str,
    namespace: Option<&str>,
    storage_size: &str,
) -> Value {
    let mut metadata = serde_json::Map::new();
    metadata.insert("name".to_string(), Value::String(claim_name.to_string()));
    if let Some(ns) = namespace {
        metadata.insert("namespace".to_string(), Value::String(ns.to_string()));
    }
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": Value::Object(metadata),
        "spec": {
            "storageClassName": snapshot_class,
            "accessModes": ["ReadWriteOnce"],
            "dataSource": {
                "apiGroup": "snapshot.storage.k8s.io",
                "kind": "VolumeSnapshot",
                "name": source_snapshot
            },
            "resources": {
                "requests": {
                    "storage": storage_size
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::molock::format_http_response;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[test]
    fn parses_loopback_urls_and_rejects_unsafe_inputs() {
        let p1 = parse_loopback_http_url("http://127.0.0.1:9000/api/v2/").unwrap();
        assert_eq!(p1.host, "127.0.0.1");
        assert_eq!(p1.port, 9000);
        assert_eq!(p1.base_path, "/api/v2");

        let p2 = parse_loopback_http_url("http://localhost").unwrap();
        assert_eq!(p2.host, "localhost");
        assert_eq!(p2.port, 80);
        assert_eq!(p2.base_path, "");

        let p3 = parse_loopback_http_url("http://[::1]:8081/v2").unwrap();
        assert_eq!(p3.host, "::1");
        assert_eq!(p3.port, 8081);
        assert_eq!(p3.base_path, "/v2");

        for bad in [
            "https://console.neon.tech/api/v2",
            "http://example.com/api",
            "http://127.0.0.1:0/api",
            "http://127.0.0.1:abc/api",
            "http://[::1/api",
            "http://[::1]evil",
            "http://127.0.0.1:9000/a b",
        ] {
            assert!(
                parse_loopback_http_url(bad).is_err(),
                "expected error for {bad}"
            );
        }
        for bad_auth in ["http://user@127.0.0.1:9000", "http://"] {
            assert!(matches!(
                parse_loopback_http_url(bad_auth),
                Err(RunnerError::ServiceFailed(msg)) if msg.contains("userinfo or empty host")
            ));
        }
    }

    #[test]
    fn builds_neon_payloads_and_k8s_pvc_manifest() {
        let (path, payload) =
            build_neon_create_branch_request("proj-1", Some("br-main"), "step-it");
        assert_eq!(path, "/projects/proj-1/branches");
        assert_eq!(payload["branch"]["name"], "step-it");
        assert_eq!(payload["branch"]["parent_id"], "br-main");

        let (_, no_parent) = build_neon_create_branch_request("proj-1", None, "step-it");
        assert!(no_parent["branch"].get("parent_id").is_none());

        assert_eq!(
            build_neon_delete_branch_path("proj-1", "br-temp"),
            "/projects/proj-1/branches/br-temp"
        );

        let (id, url) = parse_neon_create_branch_response(
            r#"{"branch":{"id":"br-temp"},"connection_uris":[{"connection_uri":"postgres://127.0.0.1:5432/db"}]}"#,
        )
        .unwrap();
        assert_eq!(id, "br-temp");
        assert_eq!(url.as_deref(), Some("postgres://127.0.0.1:5432/db"));
        assert!(parse_neon_create_branch_response(r#"{"branch":{}}"#).is_err());

        let pvc = build_k8s_volume_snapshot_pvc_manifest(
            "sumex-pg-1",
            "csi-snap",
            "seed-snap",
            Some("ci"),
            "2Gi",
        );
        assert_eq!(pvc["kind"], "PersistentVolumeClaim");
        assert_eq!(pvc["metadata"]["name"], "sumex-pg-1");
        assert_eq!(pvc["metadata"]["namespace"], "ci");
        assert_eq!(pvc["spec"]["storageClassName"], "csi-snap");
        assert_eq!(pvc["spec"]["dataSource"]["name"], "seed-snap");
        assert_eq!(pvc["spec"]["resources"]["requests"]["storage"], "2Gi");

        let pvc_no_ns = build_k8s_volume_snapshot_pvc_manifest(
            "sumex-pg-2",
            "csi-snap",
            "seed-snap",
            None,
            "1Gi",
        );
        assert!(pvc_no_ns["metadata"].get("namespace").is_none());
    }

    #[tokio::test]
    async fn provisions_and_tears_down_neon_branch_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_srv = Arc::clone(&requests);

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(2), listener.accept())
                        .await
                        .expect("timed out waiting for neon request")
                        .unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                reqs_srv.lock().unwrap().push(raw.clone());
                let resp = if raw.starts_with("POST ") {
                    format_http_response(
                        201,
                        "application/json",
                        &BTreeMap::new(),
                        br#"{"branch":{"id":"br-ephemeral-1"},"connection_uris":[{"connection_uri":"postgres://u@127.0.0.1:5432/ephemeral"}]}"#,
                    )
                } else {
                    format_http_response(200, "application/json", &BTreeMap::new(), b"{}")
                };
                stream.write_all(&resp).await.unwrap();
            }
        });

        let api_url = format!("http://127.0.0.1:{port}/api/v2");
        let allowed = vec![format!("http://127.0.0.1:{port}")];
        let fake_key = format!("neon_{}", "t".repeat(16));
        let handle = provision_neon_branch(
            "proj_abc",
            Some("br-main"),
            &api_url,
            "sumex-step-1",
            Some(&fake_key),
            &allowed,
        )
        .await
        .unwrap();
        assert_eq!(handle.branch_id, "br-ephemeral-1");
        assert_eq!(
            handle.database_url.as_deref(),
            Some("postgres://u@127.0.0.1:5432/ephemeral")
        );
        teardown_neon_branch(&handle).await.unwrap();
        srv.await.unwrap();

        let recorded = requests.lock().unwrap();
        assert!(recorded[0].starts_with("POST /api/v2/projects/proj_abc/branches "));
        assert!(recorded[0].contains(&format!("Authorization: Bearer {fake_key}")));
        assert!(
            recorded[1].starts_with("DELETE /api/v2/projects/proj_abc/branches/br-ephemeral-1 ")
        );
    }

    #[test]
    fn sanitizes_headers_and_formats_ipv4_and_ipv6_host_headers() {
        assert_eq!(sanitize_header("ok\r\nX-Bad: 1\0"), "okX-Bad: 1");
        assert_eq!(
            format_host_header(&ParsedLoopbackUrl {
                host: "127.0.0.1".into(),
                port: 8080,
                base_path: String::new(),
            }),
            "127.0.0.1:8080"
        );
        assert_eq!(
            format_host_header(&ParsedLoopbackUrl {
                host: "::1".into(),
                port: 9090,
                base_path: "/v2".into(),
            }),
            "[::1]:9090"
        );
    }

    #[tokio::test]
    async fn neon_branch_create_and_delete_handle_error_and_404_statuses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for status in [500u16, 404, 500] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await.unwrap();
                let resp = format_http_response(
                    status,
                    "application/json",
                    &BTreeMap::new(),
                    br#"{"message":"status"}"#,
                );
                stream.write_all(&resp).await.unwrap();
            }
        });

        let api_url = format!("http://127.0.0.1:{port}");
        let allowed = vec![api_url.clone()];
        assert!(
            provision_neon_branch("p", None, &api_url, "b1", None, &[])
                .await
                .is_err()
        );
        assert!(
            provision_neon_branch("p", None, &api_url, "b1", None, &allowed)
                .await
                .is_err()
        );
        let handle = ExternalBranchHandle {
            provider: "neon".into(),
            branch_id: "br-1".into(),
            database_url: None,
            api_base_url: api_url,
            project_id: "p".into(),
            api_key: None,
        };
        assert!(teardown_neon_branch(&handle).await.is_ok());
        assert!(teardown_neon_branch(&handle).await.is_err());
        srv.await.unwrap();
    }

    #[test]
    fn wave_a1_validates_neon_identifiers_origins_and_url_passwords() {
        assert!(validate_neon_identifier("branch_id", "br-ok_1.2").is_ok());
        let exact_128 = "a".repeat(128);
        assert!(validate_neon_identifier("branch_id", &exact_128).is_ok());
        for bad in [
            "",
            ".",
            "..",
            "a..b",
            "br/1",
            "br 1",
            "br\r\nX-Injected: 1",
            &"a".repeat(129),
        ] {
            assert!(
                validate_neon_identifier("branch_id", bad).is_err(),
                "expected invalid id: {bad:?}"
            );
        }
        assert!(parse_neon_create_branch_response(r#"{"branch":{"id":"br/../admin"}}"#).is_err());

        let parsed_origins = parse_allowed_branch_hook_origins(
            " http://127.0.0.1:9001, http://localhost:9002\nhttp://[::1]:9003  ",
        );
        assert_eq!(
            parsed_origins,
            vec![
                "http://127.0.0.1:9001",
                "http://localhost:9002",
                "http://[::1]:9003"
            ]
        );
        let target = parse_loopback_http_url("http://127.0.0.1:9001/api/v2").unwrap();
        assert!(validate_branch_hook_origin(&target, &[]).is_err());
        assert!(
            validate_branch_hook_origin(&target, &["http://127.0.0.1:9001/api".into()]).is_err()
        );
        assert!(validate_branch_hook_origin(&target, &["http://127.0.0.1:9002".into()]).is_err());
        assert!(validate_branch_hook_origin(&target, &["http://localhost:9001".into()]).is_err());
        assert!(validate_branch_hook_origin(&target, &["invalid".into()]).is_err());
        assert!(validate_branch_hook_origin(&target, &parsed_origins).is_ok());

        let pw = format!("pw_{}", "x".repeat(10));
        assert_eq!(
            extract_url_password(&format!("postgres://app:{pw}@127.0.0.1:5432/db")),
            Some(pw)
        );
        assert_eq!(
            extract_url_password("postgres://app:abc@127.0.0.1:5432/db"),
            Some("abc".into())
        );
        assert_eq!(
            extract_url_password("postgres://app:@127.0.0.1:5432/db"),
            None
        );
        assert_eq!(
            extract_url_password("postgres://app:p%40ss%3A1%25x@127.0.0.1:5432/db"),
            Some("p@ss:1%x".into())
        );
        assert_eq!(
            extract_url_password_redactions("postgres://app:p%40ss%3A1%25x@127.0.0.1:5432/db"),
            vec!["p%40ss%3A1%25x".to_string(), "p@ss:1%x".to_string()]
        );
        assert_eq!(
            extract_url_password_redactions("postgres://app:plain@127.0.0.1:5432/db"),
            vec!["plain".to_string()]
        );
        assert_eq!(
            extract_url_password_redactions("postgres://app:a%zz@127.0.0.1:5432/db"),
            vec!["a%zz".to_string()]
        );
        assert_eq!(
            extract_url_password("postgres://app@127.0.0.1:5432/db"),
            None
        );
        assert_eq!(
            extract_url_password("postgres://app:abcd@127.0.0.1:5432/db"),
            Some("abcd".into())
        );
        assert_eq!(
            extract_url_password("postgres://app:pw@with@at@127.0.0.1:5432/db"),
            Some("pw@with@at".into())
        );
        assert_eq!(extract_url_password("not-a-url"), None);
    }
}
