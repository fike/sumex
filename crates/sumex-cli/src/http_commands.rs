// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use reqwest::{Client, StatusCode, Url};
use serde_json::Value;
use std::fmt::Write as _;
use std::time::Duration;

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

fn parse_base_url(http_url: &str) -> Result<Url> {
    let trimmed = http_url.trim().trim_end_matches('/');
    let url = Url::parse(trimmed)
        .with_context(|| format!("invalid HTTP control plane URL '{http_url}'"))?;
    if !matches!(url.scheme(), "http" | "https") {
        anyhow::bail!(
            "unsupported HTTP control plane URL scheme in '{http_url}' (expected http:// or https://)"
        );
    }
    Ok(url)
}

fn attach_bearer(req: reqwest::RequestBuilder, token: Option<&str>) -> reqwest::RequestBuilder {
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        req.bearer_auth(tok)
    } else {
        req
    }
}

fn format_http_error(action: &str, url: &Url, status: StatusCode, body: &str) -> anyhow::Error {
    if status == StatusCode::UNAUTHORIZED {
        anyhow::anyhow!(
            "{action} failed at {url}: HTTP 401 Unauthorized (pass `--token <TOKEN>` or set `SUMEX_AUTH_TOKEN`)"
        )
    } else if status == StatusCode::NOT_FOUND {
        anyhow::anyhow!(
            "{action} failed at {url}: HTTP 404 Not Found (verify the run ID and step ID)"
        )
    } else {
        let snippet: String = body.trim().chars().take(240).collect();
        if snippet.is_empty() {
            anyhow::anyhow!("{action} failed at {url}: HTTP {status}")
        } else {
            anyhow::anyhow!("{action} failed at {url}: HTTP {status}: {snippet}")
        }
    }
}

async fn get_json_with_timeout(
    url: Url,
    token: Option<&str>,
    action: &str,
    timeout: Duration,
) -> Result<Value> {
    let client = Client::builder()
        .timeout(timeout)
        .build()
        .context("failed to build HTTP client")?;
    let resp = attach_bearer(client.get(url.clone()), token)
        .header("accept", "application/json")
        .send()
        .await
        .with_context(|| format!("{action} request failed at {url} (is sumex-server running?)"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format_http_error(action, &url, status, &body));
    }
    resp.json::<Value>()
        .await
        .with_context(|| format!("{action} returned invalid JSON from {url}"))
}

async fn get_json(url: Url, token: Option<&str>, action: &str) -> Result<Value> {
    get_json_with_timeout(url, token, action, HTTP_TIMEOUT).await
}

pub(crate) async fn fetch_step_logs(
    http_url: &str,
    token: Option<&str>,
    run_id: &str,
    step: Option<&str>,
    tail_bytes: Option<usize>,
) -> Result<Value> {
    let rid = run_id.trim();
    if rid.is_empty() {
        anyhow::bail!("run_id must not be empty");
    }
    let mut url = parse_base_url(http_url)?;
    {
        let mut segs = url
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("cannot append path segments to '{http_url}'"))?;
        segs.push("runs").push(rid).push("logs");
    }
    {
        let mut qp = url.query_pairs_mut();
        if let Some(s) = step.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("step", s);
        }
        if let Some(bytes) = tail_bytes {
            qp.append_pair("tail_bytes", &bytes.to_string());
        }
    }
    get_json(url, token, "sumex logs").await
}

pub(crate) async fn fetch_runs(
    http_url: &str,
    token: Option<&str>,
    repo_id: Option<&str>,
    state: Option<&str>,
    limit: usize,
) -> Result<Value> {
    if !(1..=200).contains(&limit) {
        anyhow::bail!("limit must be between 1 and 200 (got {limit})");
    }
    let mut url = parse_base_url(http_url)?;
    {
        let mut segs = url
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("cannot append path segments to '{http_url}'"))?;
        segs.push("runs");
    }
    {
        let mut qp = url.query_pairs_mut();
        if let Some(r) = repo_id.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("repo_id", r);
        }
        if let Some(st) = state.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("state", st);
        }
        qp.append_pair("limit", &limit.to_string());
    }
    get_json(url, token, "sumex runs").await
}

pub(crate) async fn fetch_finops(
    http_url: &str,
    token: Option<&str>,
    repo_id: Option<&str>,
    since_ms: Option<i64>,
) -> Result<Value> {
    let mut url = parse_base_url(http_url)?;
    {
        let mut segs = url
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("cannot append path segments to '{http_url}'"))?;
        segs.push("finops");
    }
    {
        let mut qp = url.query_pairs_mut();
        if let Some(r) = repo_id.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("repo_id", r);
        }
        if let Some(since) = since_ms {
            qp.append_pair("since_ms", &since.to_string());
        }
    }
    get_json(url, token, "sumex finops").await
}

pub(crate) fn format_logs_header(data: &Value) -> String {
    let run_id = data.get("run_id").and_then(Value::as_str).unwrap_or("-");
    let step_id = data.get("step_id").and_then(Value::as_str).unwrap_or("-");
    let state = data.get("state").and_then(Value::as_str).unwrap_or("-");
    let exit_code = data.get("exit_code").and_then(Value::as_i64).unwrap_or(0);
    let returned = data
        .get("returned_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total = data.get("total_bytes").and_then(Value::as_u64).unwrap_or(0);
    let truncated = data
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let trunc_label = if truncated { " (tail truncated)" } else { "" };
    format!(
        "# run={run_id} step={step_id} state={state} exit={exit_code} bytes={returned}/{total}{trunc_label}\n"
    )
}

pub(crate) fn format_logs_body(data: &Value) -> String {
    let log = data.get("log").and_then(Value::as_str).unwrap_or("");
    let mut out = String::new();
    if !log.is_empty() {
        out.push_str(log);
        if !log.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

pub(crate) fn format_logs_raw_body(data: &Value) -> &str {
    data.get("log").and_then(Value::as_str).unwrap_or("")
}

pub(crate) fn format_logs_text(data: &Value) -> String {
    let mut out = format_logs_header(data);
    out.push_str(&format_logs_body(data));
    out
}

pub(crate) fn format_runs_text(data: &Value) -> String {
    let Some(runs) = data.get("runs").and_then(Value::as_array) else {
        return "No matching runs found.\n".to_string();
    };
    if runs.is_empty() {
        return "No matching runs found.\n".to_string();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<24} {:<24} {:<18} {:<22} {:<10} CACHE(E/A/M)",
        "RUN_ID", "REPO", "STATE", "DECISION", "LATENCY"
    );
    for r in runs {
        let id = r.get("run_id").and_then(Value::as_str).unwrap_or("-");
        let repo = r.get("repo_id").and_then(Value::as_str).unwrap_or("-");
        let state = r.get("state").and_then(Value::as_str).unwrap_or("-");
        let decision = r.get("decision").and_then(Value::as_str).unwrap_or("-");
        let latency = r
            .get("patch_to_feedback_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let exact = r
            .get("cache_hits_exact")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ast = r.get("cache_hits_ast").and_then(Value::as_u64).unwrap_or(0);
        let miss = r.get("cache_misses").and_then(Value::as_u64).unwrap_or(0);
        let _ = writeln!(
            out,
            "{id:<24} {repo:<24} {state:<18} {decision:<22} {latency:>6}ms   {exact}/{ast}/{miss}"
        );
    }
    out
}

pub(crate) fn format_finops_text(data: &Value) -> String {
    let total_runs = data.get("total_runs").and_then(Value::as_u64).unwrap_or(0);
    let passed = data.get("passed_runs").and_then(Value::as_u64).unwrap_or(0);
    let failed = data.get("failed_runs").and_then(Value::as_u64).unwrap_or(0);
    let blocked = data
        .get("blocked_runs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tokens_saved = data
        .get("total_tokens_saved")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let vcpu_ms = data
        .get("total_compute_vcpu_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let avg_fb = data
        .get("avg_patch_to_feedback_ms")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let abandon = data
        .get("abandonment_rate")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let avg_loops = data
        .get("avg_convergence_loops")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let exact = data
        .get("cache_hits_exact")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ast = data
        .get("cache_hits_ast")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let miss = data
        .get("cache_misses")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut out = String::new();
    let _ = writeln!(out, "FinOps Summary");
    let _ = writeln!(
        out,
        "  Runs: {total_runs} (passed={passed}, failed={failed}, blocked={blocked})"
    );
    let _ = writeln!(
        out,
        "  Sessions: avg_convergence_loops={avg_loops:.2}, abandonment_rate={:.1}%",
        abandon * 100.0
    );
    let _ = writeln!(
        out,
        "  Savings: tokens_saved={tokens_saved}, compute_vcpu_ms={vcpu_ms}, avg_feedback_ms={avg_fb:.1}"
    );
    let _ = writeln!(out, "  Cache: exact={exact}, ast={ast}, miss={miss}");
    if let Some(cc) = data.get("compiler_cache").and_then(Value::as_object) {
        let entries = cc.get("entries").and_then(Value::as_u64).unwrap_or(0);
        let stored_bytes = cc.get("stored_bytes").and_then(Value::as_u64).unwrap_or(0);
        let step_hits = cc.get("step_hits").and_then(Value::as_u64).unwrap_or(0);
        let step_misses = cc.get("step_misses").and_then(Value::as_u64).unwrap_or(0);
        let remote_hits = cc.get("remote_hits").and_then(Value::as_u64).unwrap_or(0);
        let remote_misses = cc.get("remote_misses").and_then(Value::as_u64).unwrap_or(0);
        let pool_a_hits = cc.get("pool_a_hits").and_then(Value::as_u64).unwrap_or(0);
        let pool_b_hits = cc.get("pool_b_hits").and_then(Value::as_u64).unwrap_or(0);
        let _ = writeln!(
            out,
            "\nCompiler Cache:\n  entries={entries}, stored_bytes={stored_bytes}, step={step_hits}/{step_misses}, remote={remote_hits}/{remote_misses}, pool_a_hits={pool_a_hits}, pool_b_hits={pool_b_hits}"
        );
    }
    if let Some(agents) = data.get("by_agent").and_then(Value::as_array)
        && !agents.is_empty()
    {
        let _ = writeln!(out, "\nBy Agent:");
        for a in agents {
            let actor_id = a.get("actor_id").and_then(Value::as_str).unwrap_or("-");
            let model = a
                .get("model_name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("-");
            let runs = a.get("runs").and_then(Value::as_u64).unwrap_or(0);
            let p = a.get("passed_runs").and_then(Value::as_u64).unwrap_or(0);
            let f = a.get("failed_runs").and_then(Value::as_u64).unwrap_or(0);
            let b = a.get("blocked_runs").and_then(Value::as_u64).unwrap_or(0);
            let ts = a.get("tokens_saved").and_then(Value::as_u64).unwrap_or(0);
            let vm = a
                .get("compute_vcpu_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let _ = writeln!(
                out,
                "  {actor_id} (model={model}): runs={runs} (p={p}/f={f}/b={b}), tokens_saved={ts}, vcpu_ms={vm}"
            );
        }
    }
    if let Some(repos) = data.get("by_repo").and_then(Value::as_array)
        && !repos.is_empty()
    {
        let _ = writeln!(out, "\nBy Repository:");
        for r in repos {
            let repo_id = r.get("repo_id").and_then(Value::as_str).unwrap_or("-");
            let runs = r.get("runs").and_then(Value::as_u64).unwrap_or(0);
            let ts = r.get("tokens_saved").and_then(Value::as_u64).unwrap_or(0);
            let vm = r
                .get("compute_vcpu_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let p = r.get("passed_runs").and_then(Value::as_u64).unwrap_or(0);
            let f = r.get("failed_runs").and_then(Value::as_u64).unwrap_or(0);
            let b = r.get("blocked_runs").and_then(Value::as_u64).unwrap_or(0);
            let re = r
                .get("cache_hits_exact")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ra = r.get("cache_hits_ast").and_then(Value::as_u64).unwrap_or(0);
            let rm = r.get("cache_misses").and_then(Value::as_u64).unwrap_or(0);
            let rab = r
                .get("abandonment_rate")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let _ = writeln!(
                out,
                "  {repo_id}: runs={runs}, tokens_saved={ts}, vcpu_ms={vm} (p={p}/f={f}/b={b}, cache={re}/{ra}/{rm}, abandon={:.1}%)",
                rab * 100.0
            );
        }
    }
    out
}

pub(crate) fn format_json_pretty(data: &Value) -> Result<String> {
    let mut s = serde_json::to_string_pretty(data)?;
    s.push('\n');
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http(
        responses: Vec<(&'static str, &'static str)>,
    ) -> (String, tokio::sync::oneshot::Receiver<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut seen = Vec::new();
            for (status_line, body) in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let slice = buf.get(..n).unwrap_or_default();
                seen.push(String::from_utf8_lossy(slice).into_owned());
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            let _ = tx.send(seen);
        });
        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn issue_305_http_commands_fetch_format_and_map_errors() {
        assert!(parse_base_url("ftp://127.0.0.1:8080").is_err());
        assert!(
            fetch_step_logs("http://127.0.0.1:8080", None, "   ", None, None)
                .await
                .is_err()
        );

        let logs_body = r#"{"run_id":"r1","step_id":"test","state":"FAILED","exit_code":1,"returned_bytes":5,"total_bytes":10,"truncated":true,"log":"boom!"}"#;
        let runs_body = r#"{"runs":[{"run_id":"r1","repo_id":"acme/app","state":"PASSED","decision":"AUTO_MERGE","patch_to_feedback_ms":42,"cache_hits_exact":1,"cache_hits_ast":2,"cache_misses":3}]}"#;
        let finops_body = r#"{"total_runs":2,"passed_runs":1,"failed_runs":1,"blocked_runs":0,"total_tokens_saved":500,"total_compute_vcpu_ms":1200,"avg_patch_to_feedback_ms":33.5,"abandonment_rate":0.25,"avg_convergence_loops":1.5,"cache_hits_exact":1,"cache_hits_ast":2,"cache_misses":3,"by_repo":[{"repo_id":"acme/app","runs":2,"tokens_saved":500,"compute_vcpu_ms":1200}]}"#;

        let (base, rx) = spawn_mock_http(vec![
            ("200 OK", logs_body),
            ("200 OK", runs_body),
            ("200 OK", finops_body),
            ("401 Unauthorized", ""),
            ("404 Not Found", ""),
            ("500 Internal Server Error", "boom-detail"),
        ])
        .await;

        let logs = fetch_step_logs(&base, Some("secret-tok"), "r1", Some("test"), Some(128))
            .await
            .unwrap();
        let logs_txt = format_logs_text(&logs);
        assert!(
            logs_txt.contains("# run=r1 step=test state=FAILED exit=1 bytes=5/10 (tail truncated)")
        );
        assert!(logs_txt.contains("boom!\n"));

        let runs = fetch_runs(
            &base,
            Some("secret-tok"),
            Some("acme/app"),
            Some("passed"),
            10,
        )
        .await
        .unwrap();
        let runs_txt = format_runs_text(&runs);
        assert!(runs_txt.contains("RUN_ID"));
        assert!(runs_txt.contains("acme/app"));
        assert!(runs_txt.contains("1/2/3"));
        assert_eq!(
            format_runs_text(&serde_json::json!({"runs":[]})),
            "No matching runs found.\n"
        );
        assert_eq!(
            format_runs_text(&serde_json::json!({})),
            "No matching runs found.\n"
        );

        let finops = fetch_finops(&base, None, Some("acme/app"), Some(1000))
            .await
            .unwrap();
        let finops_txt = format_finops_text(&finops);
        assert!(finops_txt.contains("Runs: 2 (passed=1, failed=1, blocked=0)"));
        assert!(finops_txt.contains("abandonment_rate=25.0%"));
        assert!(finops_txt.contains("acme/app: runs=2, tokens_saved=500, vcpu_ms=1200"));
        assert!(format_json_pretty(&finops).unwrap().ends_with('\n'));

        let rich_finops = serde_json::json!({
            "total_runs": 3,
            "passed_runs": 2,
            "failed_runs": 1,
            "blocked_runs": 0,
            "compiler_cache": {
                "entries": 10,
                "stored_bytes": 2048,
                "step_hits": 4,
                "step_misses": 2,
                "remote_hits": 3,
                "remote_misses": 1,
                "pool_a_hits": 2,
                "pool_b_hits": 1
            },
            "by_agent": [
                {
                    "actor_id": "agent-1",
                    "model_name": "gemini",
                    "runs": 3,
                    "passed_runs": 2,
                    "failed_runs": 1,
                    "blocked_runs": 0,
                    "tokens_saved": 900,
                    "compute_vcpu_ms": 1500
                }
            ],
            "by_repo": [
                {
                    "repo_id": "acme/app",
                    "runs": 3,
                    "passed_runs": 2,
                    "failed_runs": 1,
                    "blocked_runs": 0,
                    "tokens_saved": 900,
                    "compute_vcpu_ms": 1500,
                    "cache_hits_exact": 5,
                    "cache_hits_ast": 2,
                    "cache_misses": 1,
                    "abandonment_rate": 0.1
                }
            ]
        });
        let rich_txt = format_finops_text(&rich_finops);
        assert!(rich_txt.contains("Compiler Cache:"), "{rich_txt}");
        assert!(
            rich_txt.contains("entries=10, stored_bytes=2048"),
            "{rich_txt}"
        );
        assert!(rich_txt.contains("By Agent:"), "{rich_txt}");
        assert!(
            rich_txt.contains("agent-1 (model=gemini): runs=3"),
            "{rich_txt}"
        );
        assert!(
            rich_txt.contains("cache=5/2/1, abandon=10.0%"),
            "{rich_txt}"
        );
        assert_eq!(format_logs_raw_body(&logs), "boom!");
        assert!(format_logs_header(&logs).starts_with("# run=r1 "));
        assert_eq!(format_logs_body(&logs), "boom!\n");
        assert!(fetch_runs(&base, None, None, None, 0).await.is_err());
        assert!(fetch_runs(&base, None, None, None, 201).await.is_err());

        let e401 = fetch_runs(&base, None, None, None, 25)
            .await
            .unwrap_err()
            .to_string();
        assert!(e401.contains("401 Unauthorized") && e401.contains("SUMEX_AUTH_TOKEN"));

        let e404 = fetch_step_logs(&base, None, "missing", None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(e404.contains("404 Not Found"));

        let e500 = fetch_finops(&base, None, None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(e500.contains("500") && e500.contains("boom-detail"));

        let reqs = rx.await.unwrap();
        let req0 = reqs.first().map(String::as_str).unwrap_or_default();
        let req1 = reqs.get(1).map(String::as_str).unwrap_or_default();
        let req2 = reqs.get(2).map(String::as_str).unwrap_or_default();
        assert!(req0.starts_with("GET /runs/r1/logs?step=test&tail_bytes=128 "));
        assert!(
            req0.to_ascii_lowercase()
                .contains("authorization: bearer secret-tok")
        );
        assert!(req1.starts_with("GET /runs?repo_id=acme%2Fapp&state=passed&limit=10 "));
        assert!(req2.starts_with("GET /finops?repo_id=acme%2Fapp&since_ms=1000 "));

        // Verify HTTP client enforces the configured timeout against a stalled server.
        let stall = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall.local_addr().unwrap();
        let _stall_task = tokio::spawn(async move {
            let (_sock, _) = stall.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let stall_url = Url::parse(&format!("http://{stall_addr}/runs")).unwrap();
        let timeout_err = tokio::time::timeout(
            Duration::from_secs(1),
            get_json_with_timeout(stall_url, None, "stall", Duration::from_millis(80)),
        )
        .await
        .expect("reqwest timeout must fire before outer 1s cap")
        .unwrap_err()
        .to_string();
        assert!(
            timeout_err.contains("stall request failed"),
            "{timeout_err}"
        );
    }
}
