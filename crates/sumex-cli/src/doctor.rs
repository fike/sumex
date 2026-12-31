// SPDX-License-Identifier: Apache-2.0

use crate::{
    CliGrpcTlsOptions, attach_auth, build_cli_endpoint, connect_control_plane, output, pb,
};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tonic::Request;

const DEFAULT_GRPC_PORT: u16 = 50051;
const DEFAULT_HTTP_PORT: u16 = 8080;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DoctorCheck {
    pub(crate) id: &'static str,
    pub(crate) category: &'static str,
    pub(crate) status: CheckStatus,
    pub(crate) summary: String,
    pub(crate) hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DoctorReport {
    pub(crate) ok: bool,
    pub(crate) server_grpc_url: String,
    pub(crate) server_http_url: String,
    pub(crate) checks: Vec<DoctorCheck>,
}

fn pass(id: &'static str, category: &'static str, summary: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        id,
        category,
        status: CheckStatus::Pass,
        summary: summary.into(),
        hint: None,
    }
}

fn warn(
    id: &'static str,
    category: &'static str,
    summary: impl Into<String>,
    hint: impl Into<String>,
) -> DoctorCheck {
    DoctorCheck {
        id,
        category,
        status: CheckStatus::Warn,
        summary: summary.into(),
        hint: Some(hint.into()),
    }
}

fn fail(
    id: &'static str,
    category: &'static str,
    summary: impl Into<String>,
    hint: impl Into<String>,
) -> DoctorCheck {
    DoctorCheck {
        id,
        category,
        status: CheckStatus::Fail,
        summary: summary.into(),
        hint: Some(hint.into()),
    }
}

fn extract_host_and_port_from_url(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let without_scheme = if lower.starts_with("http://") {
        trimmed.get(7..).unwrap_or("")
    } else if lower.starts_with("https://") {
        trimmed.get(8..).unwrap_or("")
    } else {
        trimmed
    };
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_open.split_once(']')?;
        if ipv6.is_empty() {
            return None;
        }
        let port = if tail.is_empty() {
            None
        } else {
            let port_str = tail.strip_prefix(':')?;
            if port_str.is_empty() {
                None
            } else {
                Some(port_str.parse::<u16>().ok()?)
            }
        };
        return Some((format!("[{ipv6}]"), port));
    }
    match authority.split_once(':') {
        Some((h, p)) => {
            let host = h.trim();
            if host.is_empty() {
                return None;
            }
            let port = if p.is_empty() {
                None
            } else {
                Some(p.parse::<u16>().ok()?)
            };
            Some((host.to_string(), port))
        }
        None => {
            let host = authority.trim();
            (!host.is_empty()).then(|| (host.to_string(), None))
        }
    }
}

fn extract_host_from_url(raw: &str) -> Option<String> {
    extract_host_and_port_from_url(raw).map(|(host, _)| host)
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpUrlResolution {
    Resolved(String),
    RequiresExplicitHttpUrl {
        grpc_server: String,
        grpc_port: Option<u16>,
    },
}

pub(crate) fn resolve_http_url(
    grpc_server: &str,
    override_http_url: Option<&str>,
) -> HttpUrlResolution {
    if let Some(ov) = override_http_url.map(str::trim).filter(|s| !s.is_empty()) {
        return HttpUrlResolution::Resolved(ov.trim_end_matches('/').to_string());
    }
    let scheme = if grpc_server
        .trim()
        .to_ascii_lowercase()
        .starts_with("https://")
    {
        "https"
    } else {
        "http"
    };
    match extract_host_and_port_from_url(grpc_server) {
        Some((host, Some(DEFAULT_GRPC_PORT))) => {
            HttpUrlResolution::Resolved(format!("{scheme}://{host}:{DEFAULT_HTTP_PORT}"))
        }
        Some((_, grpc_port)) => HttpUrlResolution::RequiresExplicitHttpUrl {
            grpc_server: grpc_server.trim().to_string(),
            grpc_port,
        },
        None => HttpUrlResolution::RequiresExplicitHttpUrl {
            grpc_server: grpc_server.trim().to_string(),
            grpc_port: None,
        },
    }
}

pub(crate) fn require_http_url(
    grpc_server: &str,
    override_http_url: Option<&str>,
) -> Result<String> {
    match resolve_http_url(grpc_server, override_http_url) {
        HttpUrlResolution::Resolved(url) => Ok(url),
        HttpUrlResolution::RequiresExplicitHttpUrl {
            grpc_server,
            grpc_port,
        } => {
            let detail = match grpc_port {
                Some(port) => format!("port {port} (not default {DEFAULT_GRPC_PORT})"),
                None => format!("no explicit port (default gRPC port is {DEFAULT_GRPC_PORT})"),
            };
            anyhow::bail!(
                "cannot infer HTTP/MCP URL from gRPC server '{grpc_server}' because it uses {detail}; pass `--http-url <URL>` or set `SUMEX_HTTP_URL`"
            );
        }
    }
}

fn parse_host_port_base(url: &str, default_port: u16) -> Option<(String, u16, String)> {
    let trimmed = url.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let (authority, base) = match rest.find('/') {
        Some(idx) => {
            let (a, b) = rest.split_at_checked(idx)?;
            (a, b.trim_end_matches('/').to_string())
        }
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_open.split_once(']')?;
        if ipv6.is_empty() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')?.parse::<u16>().ok()?
        };
        return Some((ipv6.to_string(), port, base));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, default_port),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port, base))
}

fn format_host_header(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn decode_chunked_body(raw: &str) -> Option<String> {
    let mut rest = raw;
    let mut out = Vec::new();
    loop {
        let (size_line, after_size) = rest.split_once("\r\n")?;
        let hex_part = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(hex_part, 16).ok()?;
        if size == 0 {
            break;
        }
        let chunk = after_size.get(..size)?;
        out.extend_from_slice(chunk.as_bytes());
        rest = after_size.get(size..)?.strip_prefix("\r\n")?;
    }
    String::from_utf8(out).ok()
}

pub(crate) async fn probe_http_healthz(http_url: &str, timeout: Duration) -> DoctorCheck {
    let trimmed = http_url.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") {
        let Some((host, port, _)) = parse_host_port_base(trimmed, 443) else {
            return fail(
                "server_http_healthz",
                "server",
                format!("invalid HTTP health URL '{http_url}'"),
                "pass a valid URL via `--http-url` (for example https://ci.example:8080)",
            );
        };
        let target = format_host_header(&host, port);
        return match tokio::time::timeout(timeout, TcpStream::connect(&target)).await {
            Ok(Ok(_)) => warn(
                "server_http_healthz",
                "server",
                format!("TCP reachable at {trimmed}, but HTTPS /healthz body probe is skipped"),
                format!("run `curl -sf {trimmed}/healthz` to verify the TLS HTTP/MCP endpoint"),
            ),
            Ok(Err(e)) => fail(
                "server_http_healthz",
                "server",
                format!("cannot reach HTTPS endpoint {trimmed}: {e}"),
                "verify `sumex-server` `--http-addr` or pass `--http-url`",
            ),
            Err(_) => fail(
                "server_http_healthz",
                "server",
                format!("timed out connecting to HTTPS endpoint {trimmed}"),
                "verify firewall rules and `--http-addr` / `--http-url`",
            ),
        };
    }

    if !trimmed.starts_with("http://") {
        return fail(
            "server_http_healthz",
            "server",
            format!("unsupported HTTP health URL scheme '{http_url}'"),
            "use http:// or https:// for `--http-url`",
        );
    }

    let Some((host, port, base)) = parse_host_port_base(trimmed, DEFAULT_HTTP_PORT) else {
        return fail(
            "server_http_healthz",
            "server",
            format!("invalid HTTP health URL '{http_url}'"),
            "pass a valid URL via `--http-url` (for example http://127.0.0.1:8080)",
        );
    };

    let target = format_host_header(&host, port);
    let path = if base.is_empty() {
        "/healthz".to_string()
    } else {
        format!("{base}/healthz")
    };

    let exchange = tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(&target).await?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while buf.len() < MAX_HTTP_RESPONSE_BYTES {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if let Some(slice) = chunk.get(..n) {
                buf.extend_from_slice(slice);
            }
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    })
    .await;

    let display_url = format!("{trimmed}/healthz");
    let raw = match exchange {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            return fail(
                "server_http_healthz",
                "server",
                format!("HTTP /healthz unreachable at {display_url}: {e}"),
                "start `sumex-server` or pass `--http-url` matching `--http-addr`",
            );
        }
        Err(_) => {
            return fail(
                "server_http_healthz",
                "server",
                format!("HTTP /healthz timed out at {display_url}"),
                "verify `sumex-server` is responsive and pass `--http-url` if using a custom port",
            );
        }
    };

    let text = String::from_utf8_lossy(&raw);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return fail(
            "server_http_healthz",
            "server",
            format!("invalid HTTP response from {display_url}"),
            "verify `--http-url` points to `sumex-server`'s HTTP/MCP port (default 8080)",
        );
    };
    let status_line = head.lines().next().unwrap_or("");
    let is_200 = status_line.split_whitespace().nth(1) == Some("200");
    if !is_200 {
        return fail(
            "server_http_healthz",
            "server",
            format!("HTTP /healthz returned '{status_line}' at {display_url}"),
            "verify `--http-url` points to `sumex-server`'s HTTP/MCP listener",
        );
    }
    let is_chunked = head.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });
    let decoded_body = if is_chunked {
        match decode_chunked_body(body) {
            Some(decoded) => decoded,
            None => {
                return warn(
                    "server_http_healthz",
                    "server",
                    format!("HTTP 200 at {display_url}, but chunked body could not be decoded"),
                    "verify `--http-url` is not pointing at a different local service",
                );
            }
        }
    } else {
        body.to_string()
    };

    let Ok(val) = serde_json::from_str::<Value>(decoded_body.trim()) else {
        return warn(
            "server_http_healthz",
            "server",
            format!("HTTP 200 at {display_url}, but response body is not valid JSON"),
            "verify `--http-url` is not pointing at a different local service",
        );
    };
    let status_ok = val.get("status").and_then(Value::as_str) == Some("ok");
    let srv_ver = val
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let cli_ver = env!("CARGO_PKG_VERSION");

    if !status_ok {
        return fail(
            "server_http_healthz",
            "server",
            format!("HTTP /healthz reported unexpected status JSON at {display_url}"),
            "inspect `sumex-server` logs for startup or health issues",
        );
    }
    if srv_ver != cli_ver {
        return warn(
            "server_http_healthz",
            "server",
            format!(
                "HTTP /healthz ok at {display_url} (server v{srv_ver}, CLI v{cli_ver} mismatch)"
            ),
            "upgrade `sumex` or `sumex-server` so CLI and control plane versions match",
        );
    }

    pass(
        "server_http_healthz",
        "server",
        format!("HTTP /healthz ok at {display_url} (v{srv_ver})"),
    )
}

pub(crate) fn classify_grpc_probe(
    server: &str,
    tls_opts: &CliGrpcTlsOptions,
    res: Result<Result<pb::GetRunStatusResponse, tonic::Status>, anyhow::Error>,
) -> DoctorCheck {
    match res {
        Ok(Ok(_)) => pass(
            "server_grpc",
            "server",
            format!("gRPC ControlPlane reachable at {server}"),
        ),
        Ok(Err(status)) if status.code() == tonic::Code::NotFound => pass(
            "server_grpc",
            "server",
            format!("gRPC ControlPlane reachable at {server} and authentication accepted"),
        ),
        Ok(Err(status)) if status.code() == tonic::Code::Unauthenticated => fail(
            "server_grpc",
            "server",
            format!("gRPC reachable at {server}, but authentication failed"),
            "pass `--token <TOKEN>` or export `SUMEX_AUTH_TOKEN` matching `sumex-server`",
        ),
        Ok(Err(status)) if status.code() == tonic::Code::PermissionDenied => fail(
            "server_grpc",
            "server",
            format!("gRPC reachable at {server}, but permission was denied"),
            "verify bearer token scope and client mTLS certificate identity",
        ),
        Ok(Err(status)) => fail(
            "server_grpc",
            "server",
            format!(
                "gRPC probe returned {:?} at {server}: {}",
                status.code(),
                status.message()
            ),
            "inspect `sumex-server` logs and verify gRPC/HTTP ports are not swapped",
        ),
        Err(err) => {
            let formatted = output::format_connect_error(server, tls_opts, &err).to_string();
            let mut lines = formatted.lines();
            let summary = lines.next().unwrap_or("gRPC connection failed").to_string();
            let hint = lines.collect::<Vec<_>>().join(" ");
            fail(
                "server_grpc",
                "server",
                summary,
                if hint.is_empty() {
                    "verify `sumex-server` is running and reachable".to_string()
                } else {
                    hint
                },
            )
        }
    }
}

async fn probe_grpc_control_plane(
    server: &str,
    token: Option<&str>,
    tls_opts: &CliGrpcTlsOptions,
) -> DoctorCheck {
    let outcome = tokio::time::timeout(PROBE_TIMEOUT, async {
        let mut client = connect_control_plane(server, tls_opts).await?;
        let mut req = Request::new(pb::GetRunStatusRequest {
            run_id: "__sumex_doctor_probe__".to_string(),
        });
        attach_auth(&mut req, token)?;
        Ok::<_, anyhow::Error>(
            client
                .get_run_status(req)
                .await
                .map(|resp| resp.into_inner()),
        )
    })
    .await;

    match outcome {
        Ok(res) => classify_grpc_probe(server, tls_opts, res),
        Err(_) => fail(
            "server_grpc",
            "server",
            format!("gRPC probe timed out at {server}"),
            "verify `--server` / `SUMEX_SERVER` points to the gRPC port (default 50051)",
        ),
    }
}

enum ProbeOutput {
    Found(String),
    Missing,
    TimedOut(Duration),
}

async fn run_command_with_timeout(
    prog: &str,
    args: &[&str],
    timeout: Duration,
) -> std::result::Result<std::process::Output, ProbeOutput> {
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(_)) => Err(ProbeOutput::Missing),
        Err(_) => Err(ProbeOutput::TimedOut(timeout)),
    }
}

async fn check_git_binary() -> DoctorCheck {
    match run_command_with_timeout("git", &["--version"], PROBE_TIMEOUT).await {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            pass("git_binary", "git", format!("found {ver}"))
        }
        Ok(out) => fail(
            "git_binary",
            "git",
            format!("`git --version` exited with {}", out.status),
            "reinstall Git and ensure it is on PATH",
        ),
        Err(ProbeOutput::TimedOut(d)) => fail(
            "git_binary",
            "git",
            format!("`git --version` timed out after {} ms", d.as_millis()),
            "check whether the `git` binary or PATH filesystem is stalled",
        ),
        Err(_) => fail(
            "git_binary",
            "git",
            "`git` not found".to_string(),
            "install Git and ensure it is available on PATH",
        ),
    }
}

pub(crate) fn check_git_workspace(cwd: &Path) -> (DoctorCheck, Option<PathBuf>) {
    let out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(cwd)
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let root = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
            let has_head = Command::new("git")
                .args(["rev-parse", "--verify", "HEAD"])
                .current_dir(&root)
                .output()
                .is_ok_and(|res| res.status.success());
            let check = if has_head {
                pass(
                    "git_repo",
                    "git",
                    format!("Git repository detected at {}", root.display()),
                )
            } else {
                warn(
                    "git_repo",
                    "git",
                    format!(
                        "Git repository at {} has no commits yet (unborn HEAD)",
                        root.display()
                    ),
                    "unborn HEAD works via extra_files; create an initial commit for faster diffs",
                )
            };
            (check, Some(root))
        }
        _ => (
            warn(
                "git_repo",
                "git",
                format!("{} is not inside a Git repository", cwd.display()),
                "run `git init` before invoking `sumex run` or `sumex watch`",
            ),
            None,
        ),
    }
}

pub(crate) fn check_pipeline_and_gitignore(repo_root: &Path) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let pipeline = repo_root.join(".sumex").join("pipeline.ts");
    match std::fs::symlink_metadata(&pipeline) {
        Ok(meta) if meta.file_type().is_symlink() => checks.push(fail(
            "pipeline_file",
            "workspace",
            format!("{} is a symlink (rejected for safety)", pipeline.display()),
            "replace the symlink with a regular file via `sumex init` or `sumex import-gha`",
        )),
        Ok(meta) if meta.is_file() => checks.push(pass(
            "pipeline_file",
            "workspace",
            format!("found {}", pipeline.display()),
        )),
        Ok(_) => checks.push(fail(
            "pipeline_file",
            "workspace",
            format!("{} exists and is not a regular file", pipeline.display()),
            "remove it and run `sumex init`",
        )),
        Err(_) => checks.push(warn(
            "pipeline_file",
            "workspace",
            format!("missing {}", pipeline.display()),
            "run `sumex init` (or `sumex import-gha`) to create a pipeline",
        )),
    }

    let data_dir = repo_root.join(".sumex-data");
    if data_dir.exists() {
        let ignored = Command::new("git")
            .args(["check-ignore", "-q", ".sumex-data"])
            .current_dir(repo_root)
            .status()
            .is_ok_and(|s| s.success());
        if ignored {
            checks.push(pass(
                "sumex_data_gitignore",
                "workspace",
                ".sumex-data/ is ignored by Git",
            ));
        } else {
            checks.push(warn(
                "sumex_data_gitignore",
                "workspace",
                ".sumex-data/ exists and is not listed in .gitignore",
                "add `.sumex-data/` to `.gitignore` so local cache state stays untracked",
            ));
        }
    }

    checks
}

pub(crate) fn check_auth_and_tls(
    server: &str,
    token: Option<&str>,
    tls_opts: &CliGrpcTlsOptions,
) -> DoctorCheck {
    if let Err(err) = attach_auth(&mut Request::new(()), token) {
        return fail(
            "auth_tls",
            "security",
            format!("invalid bearer token header: {err}"),
            "remove control characters or whitespace from `--token` / `SUMEX_AUTH_TOKEN`",
        );
    }
    if let Err(err) = build_cli_endpoint(server, tls_opts) {
        return fail(
            "auth_tls",
            "security",
            format!("invalid server/TLS configuration: {err}"),
            "pair `--grpc-tls-cert` with `--grpc-tls-key` and use `https://` when TLS flags are set",
        );
    }

    let lower = server.trim().to_ascii_lowercase();
    let host = extract_host_from_url(server).unwrap_or_default();
    if lower.starts_with("http://") && !host.is_empty() && !is_loopback_host(&host) {
        return warn(
            "auth_tls",
            "security",
            format!("plaintext http:// configured for non-loopback host '{host}'"),
            "prefer `https://` with `--grpc-ca-cert` (and mTLS) outside localhost",
        );
    }

    let mode = if lower.starts_with("https://") {
        if tls_opts.cert_path.is_some() {
            "HTTPS + mTLS"
        } else {
            "HTTPS/TLS"
        }
    } else {
        "loopback HTTP"
    };
    if token.is_some_and(|t| t.trim().is_empty()) {
        return warn(
            "auth_tls",
            "security",
            "empty bearer token provided via `--token` / `SUMEX_AUTH_TOKEN`",
            "pass a non-empty secret token or unset the flag/env var for unauthenticated loopback dev",
        );
    }
    let auth_state = if token.is_some_and(|t| !t.is_empty()) {
        "bearer token set"
    } else {
        "no bearer token"
    };
    pass("auth_tls", "security", format!("{mode} ({auth_state})"))
}

async fn check_command_version(prog: &str, args: &[&str]) -> ProbeOutput {
    let out = match run_command_with_timeout(prog, args, PROBE_TIMEOUT).await {
        Ok(o) => o,
        Err(err) => return err,
    };
    if !out.status.success() {
        return ProbeOutput::Missing;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().next().unwrap_or("").trim();
    if !line.is_empty() {
        return ProbeOutput::Found(line.to_string());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let err_line = stderr.lines().next().unwrap_or("").trim();
    if !err_line.is_empty() {
        ProbeOutput::Found(err_line.to_string())
    } else {
        ProbeOutput::Missing
    }
}

async fn check_runner_overlay() -> DoctorCheck {
    let has_bin = check_command_version("fuse-overlayfs", &["--version"]).await;
    let has_dev = Path::new("/dev/fuse").exists();
    match (has_bin, has_dev) {
        (ProbeOutput::Found(ver), true) => {
            pass("runner_overlay", "runners", format!("{ver} + /dev/fuse"))
        }
        (ProbeOutput::Found(_), false) => warn(
            "runner_overlay",
            "runners",
            "fuse-overlayfs found, but /dev/fuse is missing",
            "use `--runner local` or enable FUSE device access",
        ),
        (ProbeOutput::TimedOut(d), _) => warn(
            "runner_overlay",
            "runners",
            format!(
                "fuse-overlayfs --version timed out after {} ms",
                d.as_millis()
            ),
            "check whether `fuse-overlayfs` is stalled",
        ),
        (ProbeOutput::Missing, _) => warn(
            "runner_overlay",
            "runners",
            "fuse-overlayfs not found (optional; `overlay` falls back to filtered copy)",
            "install `fuse-overlayfs` for rootless copy-on-write workspaces",
        ),
    }
}

async fn check_runner_firecracker() -> DoctorCheck {
    let fc_bin = std::env::var("SUMEX_FC_BIN").unwrap_or_else(|_| "firecracker".to_string());
    let has_fc = check_command_version(&fc_bin, &["--version"]).await;
    let has_kvm = Path::new("/dev/kvm").exists();
    match (has_fc, has_kvm) {
        (ProbeOutput::Found(ver), true) => {
            pass("runner_firecracker", "runners", format!("{ver} + /dev/kvm"))
        }
        (ProbeOutput::Found(_), false) => warn(
            "runner_firecracker",
            "runners",
            "firecracker found, but /dev/kvm is unavailable",
            "use `--runner overlay` or `--runner local` on hosts without KVM",
        ),
        (ProbeOutput::TimedOut(d), _) => warn(
            "runner_firecracker",
            "runners",
            format!("firecracker --version timed out after {} ms", d.as_millis()),
            "check whether `SUMEX_FC_BIN` is stalled",
        ),
        (ProbeOutput::Missing, true) => warn(
            "runner_firecracker",
            "runners",
            "/dev/kvm available, but firecracker binary not found (optional)",
            "set `SUMEX_FC_BIN` or install Firecracker to enable `--runner firecracker`",
        ),
        (ProbeOutput::Missing, false) => warn(
            "runner_firecracker",
            "runners",
            "Firecracker and /dev/kvm not available (optional microVM backend)",
            "use `--runner overlay` or `--runner local` for single-host development",
        ),
    }
}

fn lsm_has_landlock(raw: &str) -> bool {
    raw.split(',').any(|e| e.trim() == "landlock")
}

fn parse_proc_status_euid(raw: &str) -> Option<u32> {
    raw.lines().find_map(|line| {
        let rest = line.strip_prefix("Uid:")?;
        rest.split_whitespace().nth(1)?.parse::<u32>().ok()
    })
}

fn classify_userns_restriction(
    euid: Option<u32>,
    userns_clone: Option<&str>,
    apparmor_restrict: Option<&str>,
) -> Option<&'static str> {
    if euid == Some(0) {
        return None;
    }
    if userns_clone.is_some_and(|s| s.trim() == "0") {
        return Some("unprivileged_userns_clone=0");
    }
    if apparmor_restrict.is_some_and(|s| s.trim() == "1") {
        return Some("apparmor_restrict_unprivileged_userns=1");
    }
    None
}

fn kernel_sandbox_check_from_flags(
    has_landlock: bool,
    has_cgroups_v2: bool,
    has_user_ns: bool,
    userns_restriction: Option<&str>,
) -> DoctorCheck {
    if has_landlock && has_cgroups_v2 && has_user_ns {
        if let Some(reason) = userns_restriction {
            let hint = if reason == "unprivileged_userns_clone=0" {
                "use `--kernel-isolation best-effort` (default on overlay), enable `sysctl -w kernel.unprivileged_userns_clone=1`, or use Kata/Firecracker (`--kernel-isolation strict` fails closed)"
            } else {
                "use `--kernel-isolation best-effort` (default on overlay), configure an AppArmor profile for `sumex-server`/`sumex-worker`, or use Kata/Firecracker (`--kernel-isolation strict` fails closed)"
            };
            warn(
                "kernel_sandbox",
                "security",
                format!(
                    "Linux Landlock + cgroups v2 available, but unprivileged user namespaces restricted ({reason})"
                ),
                hint,
            )
        } else {
            pass(
                "kernel_sandbox",
                "security",
                "Linux Landlock + cgroups v2 + user namespaces available",
            )
        }
    } else {
        let mut missing = Vec::new();
        if !has_landlock {
            missing.push("landlock");
        }
        if !has_cgroups_v2 {
            missing.push("cgroups-v2");
        }
        if !has_user_ns {
            missing.push("user-ns");
        }
        warn(
            "kernel_sandbox",
            "security",
            format!("kernel sandbox features missing: {}", missing.join(", ")),
            "enable missing features or use `--kernel-isolation best-effort` / Firecracker/Kata (`--kernel-isolation strict` fails closed)",
        )
    }
}

fn check_kernel_sandbox() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let has_landlock =
            std::fs::read_to_string("/sys/kernel/security/lsm").is_ok_and(|s| lsm_has_landlock(&s));
        let has_cgroups_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let has_user_ns = Path::new("/proc/self/ns/user").exists();
        let euid = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_proc_status_euid(&s));
        let userns_clone =
            std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone").ok();
        let apparmor_restrict =
            std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").ok();
        let restriction = classify_userns_restriction(
            euid,
            userns_clone.as_deref(),
            apparmor_restrict.as_deref(),
        );
        kernel_sandbox_check_from_flags(has_landlock, has_cgroups_v2, has_user_ns, restriction)
    }
    #[cfg(not(target_os = "linux"))]
    {
        warn(
            "kernel_sandbox",
            "security",
            "Linux kernel sandbox (Landlock/seccomp/cgroups v2) unavailable on this OS",
            "use remote Linux workers or Kata/Firecracker for kernel isolation",
        )
    }
}

async fn check_container_and_k8s_tools() -> Vec<DoctorCheck> {
    let (docker_res, kubectl_res, cosign_res) = tokio::join!(
        check_command_version("docker", &["--version"]),
        check_command_version("kubectl", &["version", "--client"]),
        check_command_version("cosign", &["version"]),
    );
    let docker = match docker_res {
        ProbeOutput::Found(ver) => pass("tool_docker", "runners", ver),
        ProbeOutput::TimedOut(d) => warn(
            "tool_docker",
            "runners",
            format!("docker --version timed out after {} ms", d.as_millis()),
            "check whether Docker CLI is stalled",
        ),
        ProbeOutput::Missing => warn(
            "tool_docker",
            "runners",
            "docker CLI not found (optional)",
            "install Docker only if using compose/container builds",
        ),
    };
    let kubectl = match kubectl_res {
        ProbeOutput::Found(ver) => pass("tool_kubectl", "runners", ver),
        ProbeOutput::TimedOut(d) => warn(
            "tool_kubectl",
            "runners",
            format!("kubectl version timed out after {} ms", d.as_millis()),
            "check whether kubectl is stalled",
        ),
        ProbeOutput::Missing => warn(
            "tool_kubectl",
            "runners",
            "kubectl not found (optional)",
            "install kubectl only if operating `--runner k8s-sandbox` clusters",
        ),
    };
    let cosign = match cosign_res {
        ProbeOutput::Found(ver) => pass("tool_cosign", "security", ver),
        ProbeOutput::TimedOut(d) => warn(
            "tool_cosign",
            "security",
            format!("cosign version timed out after {} ms", d.as_millis()),
            "check whether cosign is stalled",
        ),
        ProbeOutput::Missing => warn(
            "tool_cosign",
            "security",
            "cosign not found (optional)",
            "install cosign only if signing SLSA provenance bundles (`--provenance-signing`)",
        ),
    };
    vec![docker, kubectl, cosign]
}

pub(crate) async fn run_doctor(
    cwd: &Path,
    server: &str,
    http_url: Option<&str>,
    token: Option<&str>,
    tls_opts: &CliGrpcTlsOptions,
) -> DoctorReport {
    let http_resolution = resolve_http_url(server, http_url);
    let mut checks = Vec::new();
    checks.push(check_git_binary().await);

    let (repo_check, repo_root) = check_git_workspace(cwd);
    checks.push(repo_check);
    if let Some(root) = repo_root {
        checks.extend(check_pipeline_and_gitignore(&root));
    }

    let auth_tls_check = check_auth_and_tls(server, token, tls_opts);
    let auth_tls_ok = auth_tls_check.status != CheckStatus::Fail;
    checks.push(auth_tls_check);

    let grpc_check = if auth_tls_ok {
        probe_grpc_control_plane(server, token, tls_opts).await
    } else {
        fail(
            "server_grpc",
            "server",
            "skipped gRPC probe due to invalid auth/TLS configuration",
            "fix the `auth_tls` error above and re-run `sumex doctor`",
        )
    };
    let grpc_passed = grpc_check.status == CheckStatus::Pass;
    checks.push(grpc_check);

    let (resolved_http, http_check) = match http_resolution {
        HttpUrlResolution::Resolved(url) => {
            let mut chk = probe_http_healthz(&url, PROBE_TIMEOUT).await;
            if grpc_passed && chk.status == CheckStatus::Fail {
                chk.status = CheckStatus::Warn;
                chk.hint = Some(
                    "gRPC succeeded; if `sumex-server` uses a custom HTTP port, pass `--http-url` or set `SUMEX_HTTP_URL`".to_string(),
                );
            }
            (url, chk)
        }
        HttpUrlResolution::RequiresExplicitHttpUrl {
            grpc_server,
            grpc_port,
        } => {
            let detail = match grpc_port {
                Some(port) => format!("port {port}"),
                None => "no explicit port".to_string(),
            };
            let chk = warn(
                "server_http_healthz",
                "server",
                format!(
                    "skipped HTTP /healthz probe: gRPC server '{grpc_server}' uses {detail} (not default {DEFAULT_GRPC_PORT}); not assuming :{DEFAULT_HTTP_PORT}"
                ),
                "pass `--http-url <URL>` or set `SUMEX_HTTP_URL` to probe HTTP/MCP `/healthz`",
            );
            (String::new(), chk)
        }
    };
    checks.push(http_check);

    checks.push(check_kernel_sandbox());
    let (overlay, fc, tools) = tokio::join!(
        check_runner_overlay(),
        check_runner_firecracker(),
        check_container_and_k8s_tools(),
    );
    checks.push(overlay);
    checks.push(fc);
    checks.extend(tools);

    let ok = !checks.iter().any(|c| c.status == CheckStatus::Fail);
    DoctorReport {
        ok,
        server_grpc_url: server.to_string(),
        server_http_url: resolved_http,
        checks,
    }
}

pub(crate) fn format_doctor_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    let http_label = if report.server_http_url.is_empty() {
        "unset (pass --http-url)"
    } else {
        report.server_http_url.as_str()
    };
    let _ = writeln!(
        out,
        "Sumex Doctor (gRPC: {} | HTTP: {})",
        report.server_grpc_url, http_label
    );
    for check in &report.checks {
        let _ = writeln!(
            out,
            "  [{:<4}] {:<22} {}",
            check.status.tag(),
            check.id,
            check.summary
        );
        if let Some(hint) = &check.hint {
            let _ = writeln!(out, "         hint: {hint}");
        }
    }
    let fails = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let warns = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let verdict = if report.ok { "READY" } else { "ISSUES FOUND" };
    let _ = writeln!(
        out,
        "Summary: {verdict} ({fails} failure(s), {warns} warning(s))"
    );
    out
}

pub(crate) fn format_doctor_json(report: &DoctorReport) -> Result<String> {
    Ok(format!("{}\n", serde_json::to_string_pretty(report)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn spawn_http_mock(status: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn derives_http_url_and_parses_host_ports() {
        assert_eq!(
            resolve_http_url("http://127.0.0.1:50051", None),
            HttpUrlResolution::Resolved("http://127.0.0.1:8080".into())
        );
        assert_eq!(
            resolve_http_url("https://ci.example:50051", None),
            HttpUrlResolution::Resolved("https://ci.example:8080".into())
        );
        assert_eq!(
            resolve_http_url("http://[::1]:50051", None),
            HttpUrlResolution::Resolved("http://[::1]:8080".into())
        );
        assert_eq!(
            resolve_http_url("HTTPS://user:pass@ci.example:50051/grpc?x=1#frag", None),
            HttpUrlResolution::Resolved("https://ci.example:8080".into())
        );
        assert_eq!(
            resolve_http_url("http://127.0.0.1:50051", Some(" https://custom:9000/ ")),
            HttpUrlResolution::Resolved("https://custom:9000".into())
        );
        assert_eq!(
            resolve_http_url("http://127.0.0.1:55051", Some("http://127.0.0.1:9090/")),
            HttpUrlResolution::Resolved("http://127.0.0.1:9090".into())
        );
        assert_eq!(
            resolve_http_url("http://127.0.0.1:55051", None),
            HttpUrlResolution::RequiresExplicitHttpUrl {
                grpc_server: "http://127.0.0.1:55051".into(),
                grpc_port: Some(55051),
            }
        );
        assert_eq!(
            resolve_http_url("https://ci.example", None),
            HttpUrlResolution::RequiresExplicitHttpUrl {
                grpc_server: "https://ci.example".into(),
                grpc_port: None,
            }
        );
        assert_eq!(
            resolve_http_url("http://[::1]:60000/path", None),
            HttpUrlResolution::RequiresExplicitHttpUrl {
                grpc_server: "http://[::1]:60000/path".into(),
                grpc_port: Some(60000),
            }
        );
        assert_eq!(
            resolve_http_url("http://ci.example:notaport", None),
            HttpUrlResolution::RequiresExplicitHttpUrl {
                grpc_server: "http://ci.example:notaport".into(),
                grpc_port: None,
            }
        );
        assert_eq!(
            extract_host_and_port_from_url("http://user:pw@[::1]:50051/base"),
            Some(("[::1]".into(), Some(50051)))
        );
        assert_eq!(
            extract_host_and_port_from_url("http://[::1]/base"),
            Some(("[::1]".into(), None))
        );
        assert_eq!(
            extract_host_and_port_from_url("http://example.com:/base"),
            Some(("example.com".into(), None))
        );
        assert_eq!(
            extract_host_and_port_from_url("http://[::1]:/base"),
            Some(("[::1]".into(), None))
        );
        assert_eq!(extract_host_and_port_from_url("http://[]"), None);
        assert_eq!(extract_host_and_port_from_url("http://:50051"), None);
        let req_err = require_http_url("http://127.0.0.1:55051", None)
            .unwrap_err()
            .to_string();
        assert!(req_err.contains("--http-url"), "{req_err}");
        assert!(req_err.contains("SUMEX_HTTP_URL"), "{req_err}");
        assert!(req_err.contains("55051"), "{req_err}");
        let req_no_port = require_http_url("https://ci.example", None)
            .unwrap_err()
            .to_string();
        assert!(req_no_port.contains("no explicit port"), "{req_no_port}");
        assert_eq!(
            require_http_url("http://127.0.0.1:50051", None).unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            parse_host_port_base("http://[::1]:8081/prefix/", 8080),
            Some(("::1".into(), 8081, "/prefix".into()))
        );
        assert_eq!(
            parse_host_port_base("http://localhost", 8080),
            Some(("localhost".into(), 8080, String::new()))
        );
        assert!(parse_host_port_base("ftp://localhost:8080", 8080).is_none());
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("ci.example"));
    }

    #[tokio::test]
    async fn issue_457_run_doctor_skips_http_probe_on_non_default_grpc_port() {
        let dir = tempfile::tempdir().unwrap();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let grpc_url = format!("http://127.0.0.1:{port}");
        let no_tls = CliGrpcTlsOptions::default();

        let report = run_doctor(dir.path(), &grpc_url, None, None, &no_tls).await;
        assert_eq!(report.server_http_url, "");
        let http_chk = report
            .checks
            .iter()
            .find(|c| c.id == "server_http_healthz")
            .unwrap();
        assert_eq!(http_chk.status, CheckStatus::Warn);
        assert!(
            http_chk.summary.contains("not assuming :8080"),
            "{}",
            http_chk.summary
        );
        let text = format_doctor_text(&report);
        assert!(text.contains("HTTP: unset (pass --http-url)"), "{text}");
    }

    #[tokio::test]
    async fn probes_http_healthz_across_ok_mismatch_error_https_and_closed_port() {
        let ver = env!("CARGO_PKG_VERSION");
        let ok_url = spawn_http_mock(
            "200 OK",
            &format!(r#"{{"status":"ok","service":"sumex-server","version":"{ver}"}}"#),
        )
        .await;
        assert_eq!(
            probe_http_healthz(&ok_url, Duration::from_secs(2))
                .await
                .status,
            CheckStatus::Pass
        );

        let mismatch_url = spawn_http_mock("200 OK", r#"{"status":"ok","version":"9.9.9"}"#).await;
        let mismatch = probe_http_healthz(&mismatch_url, Duration::from_secs(2)).await;
        assert_eq!(mismatch.status, CheckStatus::Warn);
        assert!(mismatch.summary.contains("mismatch"));

        let err_url = spawn_http_mock("500 Internal Server Error", "{}").await;
        assert_eq!(
            probe_http_healthz(&err_url, Duration::from_secs(2))
                .await
                .status,
            CheckStatus::Fail
        );

        let bad_json_url = spawn_http_mock("200 OK", "not-json").await;
        assert_eq!(
            probe_http_healthz(&bad_json_url, Duration::from_secs(2))
                .await
                .status,
            CheckStatus::Warn
        );

        let tls_url = spawn_http_mock("200 OK", "{}").await;
        let https_url = tls_url.replacen("http://", "https://", 1);
        let https_check = probe_http_healthz(&https_url, Duration::from_secs(2)).await;
        assert_eq!(https_check.status, CheckStatus::Warn);
        assert!(https_check.summary.contains("skipped"));

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        assert_eq!(
            probe_http_healthz(&format!("http://127.0.0.1:{port}"), Duration::from_secs(1))
                .await
                .status,
            CheckStatus::Fail
        );
        assert_eq!(
            probe_http_healthz("ftp://127.0.0.1:8080", Duration::from_secs(1))
                .await
                .status,
            CheckStatus::Fail
        );
    }

    #[test]
    fn classifies_grpc_probes_and_validates_auth_and_workspace() {
        let no_tls = CliGrpcTlsOptions::default();
        assert_eq!(
            classify_grpc_probe(
                "http://127.0.0.1:50051",
                &no_tls,
                Ok(Err(tonic::Status::not_found("missing")))
            )
            .status,
            CheckStatus::Pass
        );
        assert_eq!(
            classify_grpc_probe(
                "http://127.0.0.1:50051",
                &no_tls,
                Ok(Err(tonic::Status::unauthenticated("nope")))
            )
            .status,
            CheckStatus::Fail
        );
        assert_eq!(
            classify_grpc_probe(
                "http://127.0.0.1:50051",
                &no_tls,
                Ok(Err(tonic::Status::permission_denied("denied")))
            )
            .status,
            CheckStatus::Fail
        );
        assert_eq!(
            classify_grpc_probe(
                "http://127.0.0.1:50051",
                &no_tls,
                Err(anyhow::anyhow!("Connection refused (os error 111)"))
            )
            .status,
            CheckStatus::Fail
        );

        assert_eq!(
            check_auth_and_tls("http://127.0.0.1:50051", Some("tok"), &no_tls).status,
            CheckStatus::Pass
        );
        assert_eq!(
            check_auth_and_tls("http://remote.example:50051", None, &no_tls).status,
            CheckStatus::Warn
        );
        assert_eq!(
            check_auth_and_tls("http://127.0.0.1:50051", Some("bad\nval"), &no_tls).status,
            CheckStatus::Fail
        );
        let bad_tls = CliGrpcTlsOptions {
            cert_path: Some(PathBuf::from("only-cert.pem")),
            ..Default::default()
        };
        assert_eq!(
            check_auth_and_tls("https://127.0.0.1:50051", None, &bad_tls).status,
            CheckStatus::Fail
        );

        let non_git = tempfile::tempdir().unwrap();
        let (ng_check, ng_root) = check_git_workspace(non_git.path());
        assert_eq!(ng_check.status, CheckStatus::Warn);
        assert!(ng_root.is_none());

        let repo = tempfile::tempdir().unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(repo.path())
                .status()
                .unwrap()
                .success()
        );
        let (unborn, root) = check_git_workspace(repo.path());
        assert_eq!(unborn.status, CheckStatus::Warn);
        assert!(root.is_some());
        std::fs::create_dir_all(repo.path().join(".sumex")).unwrap();
        std::fs::write(repo.path().join(".sumex/pipeline.ts"), "// ok\n").unwrap();
        std::fs::create_dir_all(repo.path().join(".sumex-data")).unwrap();
        let ws_checks = check_pipeline_and_gitignore(repo.path());
        assert_eq!(ws_checks[0].status, CheckStatus::Pass);
        assert_eq!(ws_checks[1].status, CheckStatus::Warn);
    }

    #[test]
    fn formats_doctor_text_and_json_cleanly() {
        let report = DoctorReport {
            ok: false,
            server_grpc_url: "http://127.0.0.1:50051".into(),
            server_http_url: "http://127.0.0.1:8080".into(),
            checks: vec![
                pass("git_binary", "git", "found git 2.48"),
                fail(
                    "server_grpc",
                    "server",
                    "failed to connect",
                    "start sumex-server",
                ),
            ],
        };
        let text = format_doctor_text(&report);
        assert!(text.contains("[PASS]"));
        assert!(text.contains("[FAIL]"));
        assert!(text.contains("ISSUES FOUND (1 failure(s), 0 warning(s))"));
        assert!(text.contains("hint: start sumex-server"));

        let raw_json = format_doctor_json(&report).unwrap();
        let parsed: Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["checks"][0]["status"], "pass");
        assert_eq!(parsed["checks"][1]["status"], "fail");
    }

    #[tokio::test]
    async fn wave_d1_chunked_healthz_display_url_empty_token_sandbox_and_cosign() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        assert_eq!(
            decode_chunked_body("7;ext=1\r\n{\"ok\":t\r\n5\r\nrue}\n\r\n0\r\n\r\n").as_deref(),
            Some("{\"ok\":true}\n")
        );
        assert_eq!(decode_chunked_body("zz\r\nhi\r\n0\r\n\r\n"), None);
        assert_eq!(decode_chunked_body("5\r\nabc"), None);
        assert_eq!(decode_chunked_body("3\r\nabcX0\r\n\r\n"), None);

        let spawn_raw = |resp: &'static str| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
            port
        };

        let ok_chunked_port = spawn_raw(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1d\r\n{\"status\":\"ok\",\"version\":\"1\"}\r\n0\r\n\r\n",
        )
        .await;
        let ok_chk = probe_http_healthz(
            &format!("http://127.0.0.1:{ok_chunked_port}/api"),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(ok_chk.status, CheckStatus::Warn, "{}", ok_chk.summary);
        assert!(
            ok_chk.summary.contains("/api/healthz"),
            "{}",
            ok_chk.summary
        );
        assert!(
            !ok_chk.summary.contains("/api/api/healthz"),
            "{}",
            ok_chk.summary
        );

        let bad_chunked_port =
            spawn_raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nnot-hex\r\n\r\n").await;
        let bad_chk = probe_http_healthz(
            &format!("http://127.0.0.1:{bad_chunked_port}"),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(bad_chk.status, CheckStatus::Warn);
        assert!(
            bad_chk
                .summary
                .contains("chunked body could not be decoded"),
            "{}",
            bad_chk.summary
        );

        let no_tls = CliGrpcTlsOptions::default();
        for empty in ["", "   "] {
            let auth = check_auth_and_tls("http://127.0.0.1:50051", Some(empty), &no_tls);
            assert_eq!(auth.status, CheckStatus::Warn);
            assert!(
                auth.summary.contains("empty bearer token"),
                "{}",
                auth.summary
            );
        }

        // Non-chunked response whose unrelated header mentions "chunked" must NOT be chunk-decoded.
        let decoy_header_port = spawn_raw(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nX-Note: chunked\r\n\r\n{\"status\":\"ok\",\"version\":\"1\"}",
        )
        .await;
        let decoy_chk = probe_http_healthz(
            &format!("http://127.0.0.1:{decoy_header_port}"),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(decoy_chk.status, CheckStatus::Warn, "{}", decoy_chk.summary);
        assert!(
            decoy_chk.summary.contains("mismatch"),
            "decoy X-Note: chunked must not trigger chunk decoding: {}",
            decoy_chk.summary
        );

        let sb = check_kernel_sandbox();
        assert_eq!(sb.id, "kernel_sandbox");
        assert_eq!(sb.category, "security");
        assert!(lsm_has_landlock("selinux,landlock,bpf"));
        assert!(!lsm_has_landlock("selinux,bpf"));
        assert_eq!(
            parse_proc_status_euid("Name:\tsumex\nUid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_proc_status_euid("Uid:\t1000\t0\t0\t0\n"), Some(0));
        assert_eq!(parse_proc_status_euid("Name:\tsumex\n"), None);
        assert_eq!(
            classify_userns_restriction(Some(0), Some("0"), Some("1")),
            None
        );
        assert_eq!(
            classify_userns_restriction(Some(1000), Some("0"), Some("0")),
            Some("unprivileged_userns_clone=0")
        );
        assert_eq!(
            classify_userns_restriction(Some(1000), Some("1"), Some("1")),
            Some("apparmor_restrict_unprivileged_userns=1")
        );
        assert_eq!(
            classify_userns_restriction(Some(1000), Some("1"), Some("0")),
            None
        );
        assert_eq!(classify_userns_restriction(None, None, None), None);
        assert_eq!(
            kernel_sandbox_check_from_flags(true, true, true, None).status,
            CheckStatus::Pass
        );
        let restricted = kernel_sandbox_check_from_flags(
            true,
            true,
            true,
            Some("apparmor_restrict_unprivileged_userns=1"),
        );
        assert_eq!(restricted.status, CheckStatus::Warn);
        assert!(
            restricted
                .summary
                .contains("apparmor_restrict_unprivileged_userns=1")
        );
        assert!(restricted.hint.as_deref().is_some_and(|h| {
            h.contains("best-effort")
                && h.contains("AppArmor")
                && h.contains("--kernel-isolation strict")
                && h.contains("fails closed")
        }));
        let sysctl_restricted =
            kernel_sandbox_check_from_flags(true, true, true, Some("unprivileged_userns_clone=0"));
        assert_eq!(sysctl_restricted.status, CheckStatus::Warn);
        assert!(
            sysctl_restricted
                .summary
                .contains("unprivileged_userns_clone=0")
        );
        assert!(sysctl_restricted.hint.as_deref().is_some_and(|h| {
            h.contains("sysctl -w kernel.unprivileged_userns_clone=1")
                && h.contains("--kernel-isolation strict")
                && h.contains("fails closed")
                && !h.contains("AppArmor")
        }));
        let miss_ll = kernel_sandbox_check_from_flags(false, true, true, None);
        assert_eq!(miss_ll.status, CheckStatus::Warn);
        assert_eq!(miss_ll.summary, "kernel sandbox features missing: landlock");
        assert!(
            miss_ll.hint.as_deref().is_some_and(
                |h| h.contains("--kernel-isolation strict") && h.contains("fails closed")
            )
        );
        let miss_cg = kernel_sandbox_check_from_flags(true, false, true, None);
        assert_eq!(
            miss_cg.summary,
            "kernel sandbox features missing: cgroups-v2"
        );
        let miss_ns = kernel_sandbox_check_from_flags(true, true, false, None);
        assert_eq!(miss_ns.summary, "kernel sandbox features missing: user-ns");
        let tools = check_container_and_k8s_tools().await;
        assert!(tools.iter().any(|c| c.id == "tool_cosign"));
        let timed = run_command_with_timeout("sleep", &["10"], Duration::from_millis(50)).await;
        assert!(matches!(timed, Err(ProbeOutput::TimedOut(_))));
    }
}
