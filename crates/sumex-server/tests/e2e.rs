// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn extract_log_field(path: &Path, key: &str) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let clean = strip_ansi_escapes(&raw);
    let needle = format!("{key}=");
    for line in clean.lines() {
        if let Some((_before, rest)) = line.split_once(&needle) {
            let val = rest
                .split(|c: char| c.is_whitespace() || c == ',')
                .next()
                .unwrap_or("");
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn wait_for_server_addrs(
    child: &mut Child,
    stdout_path: &Path,
    stderr_path: &Path,
) -> (String, String) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "sumex-server exited prematurely ({status}) before logging bound addresses;\nstdout:\n{}\nstderr:\n{}",
                read_stderr_tail(stdout_path),
                read_stderr_tail(stderr_path)
            );
        }
        if let (Some(grpc_addr), Some(http_addr)) = (
            extract_log_field(stdout_path, "grpc_addr"),
            extract_log_field(stdout_path, "http_addr"),
        ) {
            return (grpc_addr, http_addr);
        }
        assert!(
            Instant::now() < deadline,
            "sumex-server did not log bound grpc_addr/http_addr within 30s;\nstdout:\n{}\nstderr:\n{}",
            read_stderr_tail(stdout_path),
            read_stderr_tail(stderr_path)
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_worker_advertise_endpoint(
    child: &mut Child,
    w_id: &str,
    stdout_path: &Path,
    stderr_path: &Path,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "worker {w_id} exited prematurely ({status}) before logging advertise_endpoint;\nstdout:\n{}\nstderr:\n{}",
                read_stderr_tail(stdout_path),
                read_stderr_tail(stderr_path)
            );
        }
        if let Some(ep) = extract_log_field(stdout_path, "advertise_endpoint") {
            return ep;
        }
        assert!(
            Instant::now() < deadline,
            "worker {w_id} did not log advertise_endpoint within 30s;\nstdout:\n{}\nstderr:\n{}",
            read_stderr_tail(stdout_path),
            read_stderr_tail(stderr_path)
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap_or_else(|e| panic!("spawn git: {e}"));
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_temp_repo() -> TempDir {
    let dir = TempDir::new().unwrap_or_else(|e| panic!("create temp repo dir: {e}"));
    let root = dir.path();

    run_git(root, &["init"]);
    run_git(root, &["config", "user.email", "sumex-e2e@example.com"]);
    run_git(root, &["config", "user.name", "Sumex E2E"]);

    std::fs::create_dir_all(root.join(".sumex"))
        .unwrap_or_else(|e| panic!("create .sumex dir: {e}"));
    std::fs::write(
        root.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "e2e-pipeline",
  steps: [
    step("lint", {
      command: ["sh", "-c", "grep -q ok hello.txt"],
      inputs: ["hello.txt"],
      resources: { vcpus: 1, memory_mb: 256, timeout_ms: 10000 },
    }),
    step("check", {
      depends_on: ["lint"],
      command: ["sh", "-c", "cat hello.txt"],
      inputs: ["hello.txt"],
      resources: { vcpus: 1, memory_mb: 256, timeout_ms: 10000 },
    }),
  ],
});
"#,
    )
    .unwrap_or_else(|e| panic!("write pipeline.ts: {e}"));
    std::fs::write(root.join("hello.txt"), "ok\n")
        .unwrap_or_else(|e| panic!("write hello.txt: {e}"));

    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "initial commit"]);
    dir
}

fn read_stderr_tail(path: &Path) -> String {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return "<unavailable>".into();
    };
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.len().saturating_sub(40);
    lines.get(start..).unwrap_or_default().join("\n")
}

async fn wait_for_healthz(
    client: &reqwest::Client,
    base_url: &str,
    child: &mut Child,
    stderr_path: &Path,
) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let url = format!("{base_url}/healthz");
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "sumex-server exited prematurely ({status}) before becoming healthy at {url}; stderr:\n{}",
                read_stderr_tail(stderr_path)
            );
        }
        if let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "sumex-server did not become healthy at {url} within 30s; stderr:\n{}",
            read_stderr_tail(stderr_path)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn mcp_call(
    client: &reqwest::Client,
    mcp_url: &str,
    token: &str,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    let resp = client
        .post(mcp_url)
        .bearer_auth(token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .unwrap_or_else(|e| panic!("send MCP request: {e}"));
    assert!(
        resp.status().is_success(),
        "MCP HTTP request failed with status {}",
        resp.status()
    );
    resp.json::<Value>()
        .await
        .unwrap_or_else(|e| panic!("parse MCP JSON response: {e}"))
}

#[tokio::test]
async fn server_mcp_and_control_plane_e2e() {
    let repo_dir = init_temp_repo();
    let data_dir = TempDir::new().expect("create temp data dir");

    let token = "e2e-test-token";

    let srv_stdout_path = data_dir.path().join("sumex-server.stdout.log");
    let srv_stdout = std::fs::File::create(&srv_stdout_path).expect("create server stdout log");
    let srv_stderr_path = data_dir.path().join("sumex-server.stderr.log");
    let srv_stderr = std::fs::File::create(&srv_stderr_path).expect("create server stderr log");
    let child = Command::new(env!("CARGO_BIN_EXE_sumex-server"))
        .env("RUST_LOG", "info")
        .args([
            "--grpc-addr",
            "127.0.0.1:0",
            "--http-addr",
            "127.0.0.1:0",
            "--data-dir",
            data_dir.path().to_str().expect("utf-8 data dir"),
            "--repo-root",
            repo_dir.path().to_str().expect("utf-8 repo root"),
            "--auth-token",
            token,
        ])
        .stdout(Stdio::from(srv_stdout))
        .stderr(Stdio::from(srv_stderr))
        .spawn()
        .expect("spawn sumex-server binary");
    let mut _guard = ChildGuard { child };
    let (grpc_addr, http_addr) =
        wait_for_server_addrs(&mut _guard.child, &srv_stdout_path, &srv_stderr_path);

    let client = reqwest::Client::new();
    let base_url = format!("http://{http_addr}");
    let mcp_url = format!("{base_url}/mcp");
    wait_for_healthz(&client, &base_url, &mut _guard.child, &srv_stderr_path).await;

    // 1. Auth enforcement: missing Bearer token returns 401 Unauthorized.
    let unauth_resp = client
        .post(&mcp_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .send()
        .await
        .expect("send unauthenticated MCP request");
    assert_eq!(unauth_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. MCP handshake & tool discovery.
    let init_resp = mcp_call(&client, &mcp_url, token, 2, "initialize", json!({})).await;
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        Value::String("sumex-mcp".into())
    );

    let list_resp = mcp_call(&client, &mcp_url, token, 3, "tools/list", json!({})).await;
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(
        tools.iter().any(|t| t["name"] == "submit_patch"),
        "expected submit_patch in tools/list: {tools:?}"
    );

    let repo_id = repo_dir.path().to_str().expect("utf-8 repo path");

    // 3. Passing speculative patch + CAS cache hit on second run.
    let pass_args = json!({
        "name": "submit_patch",
        "arguments": {
            "repo_id": repo_id,
            "base_commit": "HEAD",
            "unified_diff": "",
            "extra_files": [
                { "path": "hello.txt", "op": "upsert", "content_utf8": "ok-v2\n" }
            ]
        }
    });
    let pass_resp_1 = mcp_call(&client, &mcp_url, token, 4, "tools/call", pass_args.clone()).await;
    assert_eq!(pass_resp_1["result"]["isError"], Value::Bool(false));
    let pass_body_1 = &pass_resp_1["result"]["structuredContent"];
    assert_eq!(pass_body_1["state"], Value::String("PASSED".into()));
    let steps_1 = pass_body_1["steps"].as_array().expect("steps array");
    assert_eq!(steps_1.len(), 2);
    assert!(steps_1.iter().all(|s| s["state"] == "PASSED"));

    let pass_resp_2 = mcp_call(&client, &mcp_url, token, 5, "tools/call", pass_args).await;
    assert_eq!(pass_resp_2["result"]["isError"], Value::Bool(false));
    let pass_body_2 = &pass_resp_2["result"]["structuredContent"];
    assert_eq!(pass_body_2["state"], Value::String("PASSED".into()));
    let steps_2 = pass_body_2["steps"].as_array().expect("steps array");
    assert!(
        steps_2
            .iter()
            .all(|s| s["cache_hit"].as_str().unwrap_or("NONE") != "NONE"),
        "expected CAS cache hits on repeat patch: {steps_2:?}"
    );

    // 4. Failing speculative patch yields FAILED + distilled diagnostics.
    let fail_args = json!({
        "name": "submit_patch",
        "arguments": {
            "repo_id": repo_id,
            "base_commit": "HEAD",
            "unified_diff": "",
            "extra_files": [
                { "path": "hello.txt", "op": "upsert", "content_utf8": "invalid\n" }
            ]
        }
    });
    let fail_resp = mcp_call(&client, &mcp_url, token, 6, "tools/call", fail_args).await;
    assert_eq!(fail_resp["result"]["isError"], Value::Bool(false));
    let fail_body = &fail_resp["result"]["structuredContent"];
    assert_eq!(fail_body["state"], Value::String("FAILED".into()));
    assert_eq!(fail_body["diagnostics_available"], Value::Bool(true));
    assert!(
        !fail_body["inline_diagnostics"]
            .as_array()
            .expect("inline_diagnostics")
            .is_empty()
    );

    // 5. Secret leak hard block (`BLOCKED_BY_POLICY`).
    let fake_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let leak_diff =
        format!("--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1,2 @@\n ok\n+AWS_KEY={fake_key}\n");
    let leak_args = json!({
        "name": "submit_patch",
        "arguments": {
            "repo_id": repo_id,
            "base_commit": "HEAD",
            "unified_diff": leak_diff
        }
    });
    let leak_resp = mcp_call(&client, &mcp_url, token, 7, "tools/call", leak_args).await;
    assert_eq!(leak_resp["result"]["isError"], Value::Bool(false));
    let leak_body = &leak_resp["result"]["structuredContent"];
    assert_eq!(
        leak_body["state"],
        Value::String("BLOCKED_BY_POLICY".into())
    );
    assert_eq!(
        leak_body["policy"]["decision"],
        Value::String("BLOCK".into())
    );

    // 6. Audit log hash chain and speculative merge queue endpoints require auth.
    let unauth_audit = client
        .get(format!("{base_url}/audit/verify"))
        .send()
        .await
        .expect("unauthenticated GET /audit/verify");
    assert_eq!(unauth_audit.status(), reqwest::StatusCode::UNAUTHORIZED);

    let audit_resp = client
        .get(format!("{base_url}/audit/verify"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /audit/verify");
    assert_eq!(audit_resp.status(), reqwest::StatusCode::OK);
    let audit_json = audit_resp.json::<Value>().await.expect("parse audit JSON");
    assert_eq!(audit_json["valid"], Value::Bool(true));
    assert!(audit_json["entries"].as_u64().unwrap_or(0) >= 4);

    let unauth_queue = client
        .get(format!("{base_url}/queue"))
        .send()
        .await
        .expect("unauthenticated GET /queue");
    assert_eq!(unauth_queue.status(), reqwest::StatusCode::UNAUTHORIZED);

    let queue_resp = client
        .get(format!("{base_url}/queue"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /queue");
    assert_eq!(queue_resp.status(), reqwest::StatusCode::OK);

    // WorkerRegistryService must NOT be mounted when --runner is local.
    let mut reg_client =
        sumex_server::engine::pb::worker_registry_service_client::WorkerRegistryServiceClient::connect(
            format!("http://{grpc_addr}"),
        )
        .await
        .expect("connect gRPC server");
    let reg_err = reg_client
        .register_worker(sumex_server::engine::pb::RegisterWorkerRequest::default())
        .await
        .expect_err("WorkerRegistryService should not be mounted in local mode");
    assert_eq!(reg_err.code(), tonic::Code::Unimplemented);

    // 7. REST run lookup + SSE event stream endpoints.
    let run_id = pass_body_1["run_id"].as_str().expect("pass run_id");
    let run_resp = client
        .get(format!("{base_url}/runs/{run_id}"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /runs/{run_id}");
    assert_eq!(run_resp.status(), reqwest::StatusCode::OK);
    let run_json = run_resp.json::<Value>().await.expect("parse run JSON");
    assert_eq!(run_json["state"], Value::String("PASSED".into()));

    let sse_resp = client
        .get(format!("{base_url}/runs/{run_id}/events"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /runs/{run_id}/events");
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let sse_body = sse_resp.text().await.expect("read SSE body");
    assert!(sse_body.contains("event: run_completed"));
    assert!(sse_body.contains(run_id));

    // 8. Exercise real `sumex` CLI binary over gRPC if built alongside `sumex-server`.
    let sumex_cli_bin = Path::new(env!("CARGO_BIN_EXE_sumex-server")).with_file_name("sumex");
    if sumex_cli_bin.exists() {
        let grpc_url = format!("http://{grpc_addr}");
        let cli_run = Command::new(&sumex_cli_bin)
            .args([
                "--server",
                &grpc_url,
                "--token",
                token,
                "run",
                "--repo-id",
                repo_id,
                "--stage",
                "pre_pr",
            ])
            .current_dir(repo_dir.path())
            .output()
            .expect("run sumex cli");
        assert!(
            cli_run.status.success(),
            "sumex run failed: {}",
            String::from_utf8_lossy(&cli_run.stderr)
        );
        let cli_out = String::from_utf8_lossy(&cli_run.stdout);
        assert!(cli_out.contains("PASSED"), "got: {cli_out}");
        assert!(cli_out.contains("blast_radius="), "got: {cli_out}");

        let cli_status = Command::new(&sumex_cli_bin)
            .args(["--server", &grpc_url, "--token", token, "status", run_id])
            .output()
            .expect("run sumex status");
        assert!(cli_status.status.success());
        assert!(String::from_utf8_lossy(&cli_status.stdout).contains(run_id));

        // 8b. `sumex run --json`, `status --json`, and `doctor --json` against live server
        let cli_run_json = Command::new(&sumex_cli_bin)
            .args([
                "--server",
                &grpc_url,
                "--token",
                token,
                "run",
                "--repo-id",
                repo_id,
                "--stage",
                "pre_pr",
                "--json",
            ])
            .current_dir(repo_dir.path())
            .output()
            .expect("run sumex cli --json");
        assert!(
            cli_run_json.status.success(),
            "sumex run --json failed: {}",
            String::from_utf8_lossy(&cli_run_json.stderr)
        );
        let run_val: serde_json::Value =
            serde_json::from_slice(&cli_run_json.stdout).expect("parse run --json");
        assert!(run_val["run_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(run_val["state"], "PASSED");
        assert!(run_val["virtual_tree_hash"].is_string());
        assert_eq!(run_val["policy"]["decision"], "AUTO_MERGE");
        assert!(run_val["policy"]["blast_radius_score"].is_number());
        let step_cache = run_val["steps"][0]["cache_hit"].as_str().unwrap_or("");
        assert!(
            matches!(step_cache, "EXACT_CAS" | "AST_EARLY_CUTOFF" | "NONE"),
            "unexpected cache_hit: {step_cache}"
        );
        assert!(run_val["diagnostics_available"].is_boolean());
        assert!(run_val["inline_diagnostics"].is_array());

        let cli_status_json = Command::new(&sumex_cli_bin)
            .args([
                "--server", &grpc_url, "--token", token, "status", run_id, "--json",
            ])
            .output()
            .expect("run sumex status --json");
        assert!(cli_status_json.status.success());
        let st_val: serde_json::Value =
            serde_json::from_slice(&cli_status_json.stdout).expect("parse status --json");
        assert_eq!(st_val["run_id"], run_id);
        assert_eq!(st_val["state"], "PASSED");
        assert!(st_val["policy"].is_object());
        assert!(st_val["steps"].is_array());
        assert!(st_val["diagnostics_available"].is_boolean());
        assert!(st_val["inline_diagnostics"].is_array());

        let http_url = format!("http://{http_addr}");
        let cli_doctor = Command::new(&sumex_cli_bin)
            .args([
                "--server",
                &grpc_url,
                "--token",
                token,
                "doctor",
                "--http-url",
                &http_url,
                "--json",
            ])
            .current_dir(repo_dir.path())
            .output()
            .expect("run sumex doctor --json");
        assert!(
            cli_doctor.status.success(),
            "sumex doctor failed: stdout={} stderr={}",
            String::from_utf8_lossy(&cli_doctor.stdout),
            String::from_utf8_lossy(&cli_doctor.stderr)
        );
        let doc_val: serde_json::Value =
            serde_json::from_slice(&cli_doctor.stdout).expect("parse doctor --json");
        assert_eq!(doc_val["ok"], true);
        let doc_checks = doc_val["checks"].as_array().expect("doctor checks array");
        assert!(
            doc_checks
                .iter()
                .any(|c| c["id"] == "server_grpc" && c["status"] == "pass")
        );
        assert!(
            doc_checks
                .iter()
                .any(|c| c["id"] == "server_http_healthz" && c["status"] == "pass")
        );

        // 8c. Issue #457: global `--http-url` before subcommand, no silent `:8080` fallback,
        // and compact single-line NDJSON emission from `sumex watch --json`.
        let cli_doc_global = Command::new(&sumex_cli_bin)
            .args([
                "--server",
                &grpc_url,
                "--http-url",
                &http_url,
                "--token",
                token,
                "doctor",
                "--json",
            ])
            .current_dir(repo_dir.path())
            .output()
            .expect("run sumex --http-url doctor --json");
        assert!(
            cli_doc_global.status.success(),
            "global --http-url doctor failed: stderr={}",
            String::from_utf8_lossy(&cli_doc_global.stderr)
        );
        let doc_global_val: serde_json::Value =
            serde_json::from_slice(&cli_doc_global.stdout).expect("parse global doctor --json");
        assert_eq!(doc_global_val["ok"], true);
        assert_eq!(doc_global_val["server_http_url"], http_url);

        let cli_runs_global = Command::new(&sumex_cli_bin)
            .args([
                "--server",
                &grpc_url,
                "--http-url",
                &http_url,
                "--token",
                token,
                "runs",
                "--limit",
                "5",
                "--json",
            ])
            .current_dir(repo_dir.path())
            .output()
            .expect("run sumex --http-url runs --json");
        assert!(
            cli_runs_global.status.success(),
            "global --http-url runs failed: stderr={}",
            String::from_utf8_lossy(&cli_runs_global.stderr)
        );
        let runs_val: serde_json::Value =
            serde_json::from_slice(&cli_runs_global.stdout).expect("parse runs --json");
        assert!(runs_val["runs"].is_array());

        let cli_runs_missing_http = Command::new(&sumex_cli_bin)
            .args([
                "--server", &grpc_url, "--token", token, "runs", "--limit", "5", "--json",
            ])
            .current_dir(repo_dir.path())
            .output()
            .expect("run sumex runs without --http-url on non-default port");
        assert!(!cli_runs_missing_http.status.success());
        let missing_err = String::from_utf8_lossy(&cli_runs_missing_http.stderr);
        assert!(missing_err.contains("--http-url"), "got: {missing_err}");
        assert!(missing_err.contains("SUMEX_HTTP_URL"), "got: {missing_err}");

        let mut watch_child = Command::new(&sumex_cli_bin)
            .args([
                "--server",
                &grpc_url,
                "--token",
                token,
                "watch",
                "--repo-id",
                repo_id,
                "--stage",
                "pre_pr",
                "--interval-ms",
                "200",
                "--debounce-ms",
                "50",
                "--json",
            ])
            .current_dir(repo_dir.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sumex watch --json");
        let watch_stdout = watch_child.stdout.take().expect("watch stdout pipe");
        let (line_tx, line_rx) = std::sync::mpsc::channel();
        let reader_handle = std::thread::spawn(move || {
            use std::io::BufRead as _;
            let mut reader = std::io::BufReader::new(watch_stdout);
            let mut line = String::new();
            let res = reader.read_line(&mut line).map(|_| line);
            let _ = line_tx.send(res);
        });
        let first_line = line_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("timed out waiting for NDJSON line from sumex watch --json")
            .expect("read line from watch stdout");
        let _ = watch_child.kill();
        let _ = watch_child.wait();
        let _ = reader_handle.join();
        assert!(
            first_line.ends_with('\n'),
            "expected newline-terminated NDJSON line, got: {first_line:?}"
        );
        let ndjson_trimmed = first_line.trim_end_matches('\n');
        assert!(
            ndjson_trimmed.starts_with('{') && ndjson_trimmed.ends_with('}'),
            "expected single-line JSON object, got: {ndjson_trimmed:?}"
        );
        assert!(
            !ndjson_trimmed.contains('\n'),
            "expected single-line NDJSON, got: {ndjson_trimmed:?}"
        );
        let watch_val: serde_json::Value =
            serde_json::from_str(ndjson_trimmed).expect("parse watch NDJSON line");
        assert!(watch_val["run_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(watch_val["state"], "PASSED");
        assert!(watch_val["steps"].is_array());

        // 9. `sumex run` collects non-ignored untracked files and PolicyEngine blocks secrets inside them
        let fake_gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        std::fs::write(
            repo_dir.path().join("untracked_leak.rs"),
            format!("pub const T: &str = \"{fake_gh}\";\n"),
        )
        .expect("write untracked leak");
        let cli_leak = Command::new(&sumex_cli_bin)
            .args([
                "--server",
                &grpc_url,
                "--token",
                token,
                "run",
                "--repo-id",
                repo_id,
                "--stage",
                "pre_pr",
            ])
            .current_dir(repo_dir.path())
            .output()
            .expect("run sumex cli with untracked secret");
        assert!(!cli_leak.status.success());
        let leak_out = String::from_utf8_lossy(&cli_leak.stdout);
        assert!(
            leak_out.contains("BLOCKED_BY_POLICY"),
            "expected BLOCKED_BY_POLICY for untracked secret, got: {leak_out}"
        );
        assert!(leak_out.contains("decision=BLOCK"), "got: {leak_out}");
        assert!(leak_out.contains("SECRET_LEAK_GITHUB_TOKEN"));
    }
}

#[tokio::test]
async fn cluster_multi_worker_fanout_and_l1_delta_sync_e2e() {
    let repo_dir = TempDir::new().expect("create temp cluster repo dir");
    let root = repo_dir.path();
    run_git(root, &["init"]);
    run_git(root, &["config", "user.email", "sumex-e2e@example.com"]);
    run_git(root, &["config", "user.name", "Sumex E2E"]);

    std::fs::create_dir_all(root.join(".sumex")).expect("create .sumex dir");
    std::fs::write(
        root.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "cluster-fanout",
  steps: [
    step("job_a", {
      cache_policy: "disabled",
      command: ["sh", "-c", "sleep 0.5 && cat data.txt"],
      inputs: ["data.txt", "static.txt"],
    }),
    step("job_b", {
      cache_policy: "disabled",
      command: ["sh", "-c", "sleep 0.5 && cat data.txt"],
      inputs: ["data.txt", "static.txt"],
    }),
    step("job_c", {
      cache_policy: "disabled",
      command: ["sh", "-c", "sleep 0.5 && cat data.txt"],
      inputs: ["data.txt", "static.txt"],
    }),
  ],
});
"#,
    )
    .expect("write cluster pipeline.ts");
    std::fs::write(root.join("data.txt"), "seed-1\n").expect("write data.txt");
    std::fs::write(root.join("static.txt"), "unchanged-blob\n").expect("write static.txt");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "init cluster repo"]);

    let srv_data = TempDir::new().expect("srv data");
    let token = "cluster-e2e-token";

    let srv_stdout_path = srv_data.path().join("sumex-server.stdout.log");
    let srv_stdout = std::fs::File::create(&srv_stdout_path).expect("create cluster stdout log");
    let srv_stderr_path = srv_data.path().join("sumex-server.stderr.log");
    let srv_stderr = std::fs::File::create(&srv_stderr_path).expect("create cluster stderr log");
    let srv_child = Command::new(env!("CARGO_BIN_EXE_sumex-server"))
        .env("RUST_LOG", "info")
        .args([
            "--grpc-addr",
            "127.0.0.1:0",
            "--http-addr",
            "127.0.0.1:0",
            "--data-dir",
            srv_data.path().to_str().unwrap(),
            "--repo-root",
            root.to_str().unwrap(),
            "--auth-token",
            token,
            "--runner",
            "cluster",
            "--cluster-pool",
            "warm",
        ])
        .stdout(Stdio::from(srv_stdout))
        .stderr(Stdio::from(srv_stderr))
        .spawn()
        .expect("spawn sumex-server in cluster mode");
    let mut _srv_guard = ChildGuard { child: srv_child };
    let (grpc_addr, http_addr) =
        wait_for_server_addrs(&mut _srv_guard.child, &srv_stdout_path, &srv_stderr_path);
    let cp_url = format!("http://{grpc_addr}");

    let client = reqwest::Client::new();
    let base_url = format!("http://{http_addr}");
    wait_for_healthz(&client, &base_url, &mut _srv_guard.child, &srv_stderr_path).await;

    let worker_bin = Path::new(env!("CARGO_BIN_EXE_sumex-server")).with_file_name("sumex-worker");
    let mut _worker_guards = Vec::new();
    let mut _worker_dirs = Vec::new();
    let mut worker_stderr_paths = Vec::new();
    let mut worker_endpoints = Vec::new();

    for i in 1..=3 {
        let wdir = TempDir::new().expect("worker data dir");
        let w_id = format!("pod-worker-{i}");
        let w_stdout_path = wdir.path().join(format!("{w_id}.stdout.log"));
        let w_stdout = std::fs::File::create(&w_stdout_path).expect("create worker stdout log");
        let w_stderr_path = wdir.path().join(format!("{w_id}.stderr.log"));
        let w_stderr = std::fs::File::create(&w_stderr_path).expect("create worker stderr log");
        let mut child = Command::new(&worker_bin)
            .env("RUST_LOG", "info")
            .args([
                "--worker-id",
                &w_id,
                "--listen-addr",
                "127.0.0.1:0",
                "--control-plane-url",
                &cp_url,
                "--auth-token",
                token,
                "--pool",
                "warm",
                "--max-slots",
                "1",
                "--data-dir",
                wdir.path().to_str().unwrap(),
                "--runner",
                "local",
            ])
            .stdout(Stdio::from(w_stdout))
            .stderr(Stdio::from(w_stderr))
            .spawn()
            .expect("spawn sumex-worker");
        let w_adv =
            wait_for_worker_advertise_endpoint(&mut child, &w_id, &w_stdout_path, &w_stderr_path);
        _worker_guards.push(ChildGuard { child });
        _worker_dirs.push(wdir);
        worker_stderr_paths.push((w_id, w_stderr_path));
        worker_endpoints.push(w_adv);
    }

    let unauth_cluster = client
        .get(format!("{base_url}/cluster/status"))
        .send()
        .await
        .expect("unauthenticated GET /cluster/status");
    assert_eq!(unauth_cluster.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Wait until all 3 workers appear in GET /cluster/status
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        for (idx, g) in _worker_guards.iter_mut().enumerate() {
            if let Ok(Some(status)) = g.child.try_wait() {
                let (w_id, w_err) = &worker_stderr_paths[idx];
                panic!(
                    "worker {w_id} exited prematurely ({status}) before registering; stderr:\n{}",
                    read_stderr_tail(w_err)
                );
            }
        }
        if let Ok(resp) = client
            .get(format!("{base_url}/cluster/status"))
            .bearer_auth(token)
            .send()
            .await
            && resp.status().is_success()
        {
            let body: Value = resp.json().await.unwrap();
            if body["cluster"]["total_workers"].as_u64() == Some(3) {
                break;
            }
        }
        if Instant::now() >= deadline {
            let worker_tails = worker_stderr_paths
                .iter()
                .map(|(id, p)| format!("--- {id} ---\n{}", read_stderr_tail(p)))
                .collect::<Vec<_>>()
                .join("\n");
            panic!(
                "3 workers did not register within 30s\n--- server ---\n{}\n{worker_tails}",
                read_stderr_tail(&srv_stderr_path)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Verify gRPC WorkerRegistryService and WorkerNodeService reject unauthenticated RPCs.
    let mut cp_reg_client =
        sumex_server::engine::pb::worker_registry_service_client::WorkerRegistryServiceClient::connect(
            cp_url.clone(),
        )
        .await
        .expect("connect WorkerRegistryService");
    let unauth_reg = cp_reg_client
        .register_worker(sumex_server::engine::pb::RegisterWorkerRequest::default())
        .await
        .expect_err("RegisterWorker without bearer token must fail");
    assert_eq!(unauth_reg.code(), tonic::Code::Unauthenticated);
    let unauth_fetch = cp_reg_client
        .fetch_blobs(sumex_server::engine::pb::FetchBlobsRequest::default())
        .await
        .expect_err("FetchBlobs without bearer token must fail");
    assert_eq!(unauth_fetch.code(), tonic::Code::Unauthenticated);

    let mut worker_client =
        sumex_server::engine::pb::worker_node_service_client::WorkerNodeServiceClient::connect(
            worker_endpoints[0].clone(),
        )
        .await
        .expect("connect WorkerNodeService");
    let unauth_ping = worker_client
        .ping(sumex_server::engine::pb::WorkerPingRequest {})
        .await
        .expect_err("WorkerNodeService::Ping without bearer token must fail");
    assert_eq!(unauth_ping.code(), tonic::Code::Unauthenticated);

    let mcp_url = format!("{base_url}/mcp");
    let repo_str = root.to_str().unwrap();

    // Run 1: parallel 3-step wave across 3 workers with max_slots=1 -> 3 distinct workers!
    let r1 = mcp_call(
        &client,
        &mcp_url,
        token,
        1,
        "tools/call",
        json!({
            "name": "submit_patch",
            "arguments": {
                "repo_id": repo_str,
                "base_commit": "HEAD",
                "unified_diff": ""
            }
        }),
    )
    .await;
    let body1 = &r1["result"]["structuredContent"];
    assert_eq!(body1["state"], "PASSED");
    let steps1 = body1["steps"].as_array().unwrap();
    assert_eq!(steps1.len(), 3);
    let mut workers_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for s in steps1 {
        let wid = s["worker_id"].as_str().unwrap_or_default().to_string();
        assert!(wid.starts_with("pod-worker-"), "missing worker_id in {s:?}");
        workers_seen.insert(wid);
        assert!(s["blobs_fetched"].as_u64().unwrap_or(0) >= 2);
    }
    assert_eq!(
        workers_seen.len(),
        3,
        "expected fanout across all 3 workers"
    );

    // Run 2: single step mutating only `data.txt` -> L1 CAS reuses `.sumex/pipeline.ts` + `static.txt`, fetching only 1 blob!
    let r2 = mcp_call(
        &client,
        &mcp_url,
        token,
        2,
        "tools/call",
        json!({
            "name": "submit_patch",
            "arguments": {
                "repo_id": repo_str,
                "base_commit": "HEAD",
                "unified_diff": "",
                "target_steps": ["job_a"],
                "extra_files": [
                    { "path": "data.txt", "op": "upsert", "content_utf8": "seed-2\n" }
                ]
            }
        }),
    )
    .await;
    let body2 = &r2["result"]["structuredContent"];
    assert_eq!(body2["state"], "PASSED");
    let s2 = &body2["steps"][0];
    assert_eq!(s2["blobs_fetched"].as_u64(), Some(1));
    assert!(s2["l1_cache_hits"].as_u64().unwrap_or(0) >= 2);
}
