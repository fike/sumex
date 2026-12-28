// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sumex_core::{
    AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, IsolationTier,
    ResourceLimits, ServiceBranchHook, ServiceKind, ServiceSpec, Stage, StepSpec,
};
use sumex_dsl::evaluate_pipeline_ts;
use sumex_runner::{OverlayIsolatedRunner, RunnerError, SandboxRunner};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn python_bin() -> String {
    if std::path::Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3".to_string()
    } else {
        "python3".to_string()
    }
}

static SERVICES_E2E_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn is_port_closed(port: u16) -> bool {
    let target = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..3 {
        match TcpStream::connect_timeout(&target, Duration::from_millis(150)) {
            Err(_) => return true,
            Ok(stream) => {
                // Linux loopback TCP simultaneous-open (self-connect) can succeed when the
                // kernel assigns `port` itself as the ephemeral source port on a closed port.
                let self_connected = stream
                    .local_addr()
                    .ok()
                    .is_some_and(|addr| addr.port() == port);
                drop(stream);
                if !self_connected {
                    return false;
                }
            }
        }
    }
    true
}

fn bare_step(id: &str, cmd: Vec<String>, timeout_ms: u64, services: Vec<ServiceSpec>) -> StepSpec {
    StepSpec {
        id: id.into(),
        name: None,
        stage: Stage::PrePr,
        command: cmd,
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
        resources: ResourceLimits {
            vcpus: 1,
            memory_mb: 256,
            timeout_ms,
        },
        distiller: DistillerKind::Auto,
        isolation: IsolationTier::Auto,
        concurrency_group: None,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services,
        schedule: None,
    }
}

#[tokio::test]
async fn pipeline_ts_services_run_molock_and_cow_redis_then_teardown() {
    let _serial = SERVICES_E2E_SERIAL.lock().await;
    let ws = tempfile::tempdir().unwrap();
    let mocks_dir = ws.path().join(".sumex/mocks");
    let snap_dir = ws.path().join("fixtures/redis");
    std::fs::create_dir_all(&mocks_dir).unwrap();
    std::fs::create_dir_all(&snap_dir).unwrap();
    std::fs::write(snap_dir.join("seed.state"), "migrated-v1").unwrap();

    let mock_cfg = serde_json::json!({
        "routes": [
            {
                "method": "GET",
                "path": "/api/charge",
                "status": 200,
                "body": "{\"charged\":true}",
                "expect_calls": 1
            },
            {
                "method": "GET",
                "path": "/api/events",
                "status": 200,
                "sse_events": ["evt-1", "evt-2"]
            },
            {
                "method": "GET",
                "path": "/api/flaky",
                "status": 503,
                "body": "{\"error\":\"overloaded\"}"
            }
        ]
    });
    std::fs::write(mocks_dir.join("payments.json"), mock_cfg.to_string()).unwrap();

    // Fake Redis-like HTTP snapshot server reading and mutating `{data_dir}/seed.state`.
    let fake_redis_py = r#"
import http.server, os, sys
port = int(sys.argv[1])
data_dir = sys.argv[2]
state_file = os.path.join(data_dir, "seed.state")
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/dir":
            body = data_dir.encode()
        elif self.path == "/redis-state":
            body = open(state_file, "rb").read()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        if self.path != "/redis-state":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n)
        with open(state_file, "wb") as f:
            f.write(data)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#;
    std::fs::write(ws.path().join("fake_redis.py"), fake_redis_py).unwrap();

    // Client script exercising X-Molock-Session 403/200, SSE, 503 fault, and CoW mutation.
    let client_py = r#"
import json, os, urllib.error, urllib.request

mock_url = os.environ["MOLOCK_URL"]
mock_sess = os.environ["MOLOCK_SESSION"]
redis_port = os.environ["SUMEX_SVC_CACHE_PORT"]
redis_url = f"http://127.0.0.1:{redis_port}"

# 1. Missing X-Molock-Session must be rejected with 403.
try:
    urllib.request.urlopen(f"{mock_url}/api/charge", timeout=2)
    raise AssertionError("expected 403 without session header")
except urllib.error.HTTPError as e:
    assert e.code == 403, f"expected 403, got {e.code}"

# 2. Valid session hits expect_calls=1 route.
req = urllib.request.Request(f"{mock_url}/api/charge", headers={"X-Molock-Session": mock_sess})
with urllib.request.urlopen(req, timeout=2) as r:
    assert r.status == 200
    assert json.loads(r.read().decode())["charged"] is True

# 3. SSE stream route.
req_sse = urllib.request.Request(f"{mock_url}/api/events", headers={"X-Molock-Session": mock_sess})
with urllib.request.urlopen(req_sse, timeout=2) as r:
    assert r.status == 200
    body = r.read().decode()
    assert "data: evt-1\n\n" in body and "data: evt-2\n\n" in body

# 4. 503 fault injection route.
req_503 = urllib.request.Request(f"{mock_url}/api/flaky", headers={"X-Molock-Session": mock_sess})
try:
    urllib.request.urlopen(req_503, timeout=2)
    raise AssertionError("expected 503 fault")
except urllib.error.HTTPError as e:
    assert e.code == 503, f"expected 503, got {e.code}"

# 5. CoW redis snapshot starts at migrated-v1 and mutates isolated clone only.
with urllib.request.urlopen(f"{redis_url}/redis-state", timeout=2) as r:
    body = r.read().decode()
    assert body == "migrated-v1", f"unexpected initial state: {body!r}"
with urllib.request.urlopen(f"{redis_url}/dir", timeout=2) as r:
    clone_dir = r.read().decode()
mut_req = urllib.request.Request(f"{redis_url}/redis-state", data=b"mutated-v2", method="POST")
with urllib.request.urlopen(mut_req, timeout=2) as r:
    assert r.status == 200
with urllib.request.urlopen(f"{redis_url}/redis-state", timeout=2) as r:
    body = r.read().decode()
    assert body == "mutated-v2", f"unexpected mutated state: {body!r}"

print(json.dumps({
    "mock_port": int(os.environ["SUMEX_SVC_PAYMENTS_PORT"]),
    "redis_port": int(redis_port),
    "clone_dir": clone_dir,
}))
"#;
    std::fs::write(ws.path().join("client.py"), client_py).unwrap();

    let py = python_bin();
    let pipeline_ts = format!(
        r#"
import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "services-e2e",
  steps: [
    step("it", {{
      command: ["{py}", "client.py"],
      services: [
        {{
          name: "payments",
          kind: "molock",
          config_path: ".sumex/mocks/payments.json",
          session_isolation: true,
          verify_requests: true,
        }},
        {{
          name: "cache",
          kind: "redis",
          snapshot_dir: "fixtures/redis",
          readiness_path: "/redis-state",
          command: ["{py}", "fake_redis.py", "{{port}}", "{{data_dir}}"],
        }},
      ],
    }}),
  ],
}});
"#
    );
    let dag = evaluate_pipeline_ts(&pipeline_ts).unwrap();
    let step = dag.step_by_id("it").unwrap();
    let out = OverlayIsolatedRunner
        .execute_step(ws.path(), step)
        .await
        .unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let info: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mock_port = info["mock_port"].as_u64().unwrap() as u16;
    let redis_port = info["redis_port"].as_u64().unwrap() as u16;
    let clone_dir = info["clone_dir"].as_str().unwrap();

    // Base snapshot remains unmutated; cloned dir and loopback ports are torn down.
    assert_eq!(
        std::fs::read_to_string(snap_dir.join("seed.state")).unwrap(),
        "migrated-v1"
    );
    assert!(
        !std::path::Path::new(clone_dir).exists(),
        "cloned snapshot dir leaked: {clone_dir}"
    );
    assert!(is_port_closed(mock_port), "molock port leaked open");
    assert!(is_port_closed(redis_port), "redis port leaked open");
}

#[tokio::test]
async fn missing_expected_molock_call_fails_verification_and_tears_down() {
    let _serial = SERVICES_E2E_SERIAL.lock().await;
    let ws = tempfile::tempdir().unwrap();
    let cfg = serde_json::json!({
        "routes": [{
            "method": "POST",
            "path": "/webhook",
            "status": 200,
            "body": "{}",
            "expect_calls": 1
        }]
    });
    std::fs::write(ws.path().join("mock.json"), cfg.to_string()).unwrap();
    let collector = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_port = collector.local_addr().unwrap().port();
    let port_task = tokio::spawn(async move {
        let (mut s, _) = collector.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n])
            .trim()
            .parse::<u16>()
            .unwrap()
    });

    let step = bare_step(
        "miss-verify",
        vec![
            python_bin(),
            "-c".into(),
            format!(
                "import os, socket; s = socket.create_connection(('127.0.0.1', {collector_port}), 2); s.sendall(os.environ['SUMEX_SVC_API_PORT'].encode()); s.close()"
            ),
        ],
        5_000,
        vec![ServiceSpec {
            name: "api".into(),
            kind: ServiceKind::Molock,
            command: vec![],
            config_path: Some("mock.json".into()),
            snapshot_dir: None,
            readiness_path: None,
            startup_timeout_ms: 5_000,
            env: BTreeMap::new(),
            session_isolation: true,
            verify_requests: true,
            branch_hook: None,
        }],
    );

    let err = OverlayIsolatedRunner
        .execute_step(ws.path(), &step)
        .await
        .unwrap_err();
    assert!(matches!(err, RunnerError::ServiceVerificationFailed(_)));
    let molock_port = port_task.await.unwrap();
    assert!(
        is_port_closed(molock_port),
        "molock port leaked after verify failure"
    );
}

#[tokio::test]
async fn step_timeout_tears_down_molock_and_subprocess_services() {
    let _serial = SERVICES_E2E_SERIAL.lock().await;
    let ws = tempfile::tempdir().unwrap();
    let collector = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_port = collector.local_addr().unwrap().port();
    let port_task = tokio::spawn(async move {
        let (mut s, _) = collector.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n])
            .trim()
            .parse::<u16>()
            .unwrap()
    });

    let py_srv = r#"
import http.server, socket, sys
port = int(sys.argv[1])
collector_port = int(sys.argv[2])
s = socket.create_connection(("127.0.0.1", collector_port), 2)
s.sendall(str(port).encode())
s.close()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/slow-db-ready":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#;
    let step = bare_step(
        "timeout-step",
        vec![
            python_bin(),
            "-c".into(),
            "import time; time.sleep(5)".into(),
        ],
        200,
        vec![ServiceSpec {
            name: "slow-db".into(),
            kind: ServiceKind::Postgres,
            command: vec![
                python_bin(),
                "-c".into(),
                py_srv.into(),
                "{port}".into(),
                collector_port.to_string(),
            ],
            config_path: None,
            snapshot_dir: None,
            readiness_path: Some("/slow-db-ready".into()),
            startup_timeout_ms: 5_000,
            env: BTreeMap::new(),
            session_isolation: false,
            verify_requests: false,
            branch_hook: None,
        }],
    );

    let err = OverlayIsolatedRunner
        .execute_step(ws.path(), &step)
        .await
        .unwrap_err();
    assert!(matches!(err, RunnerError::TimedOut { .. }));
    let port = port_task.await.unwrap();
    assert!(
        is_port_closed(port),
        "subprocess service port leaked after timeout"
    );
}

#[tokio::test]
async fn neon_branch_hook_injects_env_and_deletes_on_pass_and_timeout() {
    let _serial = SERVICES_E2E_SERIAL.lock().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = listener.local_addr().unwrap().port();
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let calls_srv = Arc::clone(&calls);

    // Serve 2 cycles (pass + timeout): POST create + DELETE teardown each.
    let srv = tokio::spawn(async move {
        for i in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let first_line = req.lines().next().unwrap_or_default().to_string();
            calls_srv.lock().unwrap().push(first_line.clone());
            let body = if first_line.starts_with("POST ") {
                format!(
                    r#"{{"branch":{{"id":"br-{i}"}},"connection_uris":[{{"connection_uri":"postgres://app:neon_pw_secret99@127.0.0.1:5432/br_{i}"}}]}}"#
                )
            } else {
                "{}".to_string()
            };
            let status = if first_line.starts_with("POST ") {
                "201 Created"
            } else {
                "200 OK"
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let ws = tempfile::tempdir().unwrap();
    let mk_neon_step = |id: &str, cmd: Vec<String>, timeout_ms: u64| {
        bare_step(
            id,
            cmd,
            timeout_ms,
            vec![ServiceSpec {
                name: "pg-neon".into(),
                kind: ServiceKind::Postgres,
                command: vec![],
                config_path: None,
                snapshot_dir: None,
                readiness_path: None,
                startup_timeout_ms: 5_000,
                env: BTreeMap::new(),
                session_isolation: false,
                verify_requests: false,
                branch_hook: Some(ServiceBranchHook::Neon {
                    project_id: "proj_it".into(),
                    parent_branch_id: Some("br-main".into()),
                    api_base_url: format!("http://127.0.0.1:{api_port}/api/v2"),
                }),
            }],
        )
    };

    // 1. Default runner without allowlisted origins fails closed on loopback Neon hook.
    let deny_err = OverlayIsolatedRunner
        .execute_step(
            ws.path(),
            &mk_neon_step(
                "neon-deny",
                vec![python_bin(), "-c".into(), "pass".into()],
                5_000,
            ),
        )
        .await
        .unwrap_err();
    assert!(
        deny_err
            .to_string()
            .contains("SUMEX_NEON_ALLOWED_API_ORIGINS"),
        "unexpected error: {deny_err}"
    );

    let runner = OverlayIsolatedRunner::with_extra_env(BTreeMap::new())
        .with_allowed_branch_hook_origins(vec![format!("http://127.0.0.1:{api_port}")]);
    let pass_out = runner
        .execute_step(
            ws.path(),
            &mk_neon_step(
                "neon-pass",
                vec![
                    python_bin(),
                    "-c".into(),
                    "import json, os; print(json.dumps({'url': os.environ['DATABASE_URL'], 'id': os.environ['SUMEX_SVC_PG_NEON_BRANCH_ID']}))".into(),
                ],
                5_000,
            ),
        )
        .await
        .unwrap();
    assert_eq!(pass_out.exit_code, 0);
    let parsed: serde_json::Value = serde_json::from_slice(&pass_out.stdout).unwrap();
    assert_eq!(parsed["id"], "br-0");
    assert_eq!(
        parsed["url"],
        "postgres://app:[REDACTED_BY_SUMEX]@127.0.0.1:5432/br_0"
    );
    assert!(
        !String::from_utf8_lossy(&pass_out.stdout).contains("neon_pw_secret99"),
        "database_url password leaked into step stdout"
    );

    let timeout_err = runner
        .execute_step(
            ws.path(),
            &mk_neon_step(
                "neon-timeout",
                vec![
                    python_bin(),
                    "-c".into(),
                    "import time; time.sleep(5)".into(),
                ],
                200,
            ),
        )
        .await
        .unwrap_err();
    assert!(matches!(timeout_err, RunnerError::TimedOut { .. }));

    srv.await.unwrap();
    let recorded = calls.lock().unwrap();
    assert!(recorded[0].starts_with("POST /api/v2/projects/proj_it/branches"));
    assert!(recorded[1].starts_with("DELETE /api/v2/projects/proj_it/branches/br-0"));
    assert!(recorded[2].starts_with("POST /api/v2/projects/proj_it/branches"));
    assert!(recorded[3].starts_with("DELETE /api/v2/projects/proj_it/branches/br-2"));
}

#[tokio::test]
async fn cow_postgres_snapshot_and_k8s_volume_snapshot_manifest_injected() {
    let _serial = SERVICES_E2E_SERIAL.lock().await;
    let ws = tempfile::tempdir().unwrap();
    let snap = ws.path().join("fixtures/pg");
    std::fs::create_dir_all(&snap).unwrap();
    std::fs::write(snap.join("PG_VERSION"), "16").unwrap();

    let py_pg = r#"
import http.server, os, sys
port = int(sys.argv[1])
data_dir = sys.argv[2]
ver = open(os.path.join(data_dir, "PG_VERSION"), "rb").read()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/pg-ver":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(ver)))
        self.end_headers()
        self.wfile.write(ver)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#;
    let step = bare_step(
        "pg-k8s",
        vec![
            python_bin(),
            "-c".into(),
            "import json, os, urllib.request; port = os.environ['PGPORT']; ver = urllib.request.urlopen(f'http://127.0.0.1:{port}/pg-ver').read().decode(); m = json.loads(os.environ['SUMEX_SVC_DB_PVC_MANIFEST']); print(json.dumps({'ver': ver, 'kind': m['kind'], 'snap': m['spec']['dataSource']['name']}))".into(),
        ],
        5_000,
        vec![ServiceSpec {
            name: "db".into(),
            kind: ServiceKind::Postgres,
            command: vec![
                python_bin(),
                "-c".into(),
                py_pg.into(),
                "{port}".into(),
                "{data_dir}".into(),
            ],
            config_path: None,
            snapshot_dir: Some("fixtures/pg".into()),
            readiness_path: Some("/pg-ver".into()),
            startup_timeout_ms: 5_000,
            env: BTreeMap::new(),
            session_isolation: false,
            verify_requests: false,
            branch_hook: Some(ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class: "csi-snap".into(),
                source_snapshot: "pg-seed-16".into(),
                namespace: Some("ci-runners".into()),
                storage_size: "4Gi".into(),
            }),
        }],
    );

    let out = OverlayIsolatedRunner
        .execute_step(ws.path(), &step)
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["ver"], "16");
    assert_eq!(parsed["kind"], "PersistentVolumeClaim");
    assert_eq!(parsed["snap"], "pg-seed-16");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wave_a1_sidecar_subprocess_is_confined_by_landlock() {
    let _serial = SERVICES_E2E_SERIAL.lock().await;
    let caps = sumex_runner::sandbox::probe_kernel_capabilities(None);
    if caps.landlock_abi.is_none() {
        return;
    }
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("host-sidecar-secret.txt");
    std::fs::write(&secret, "SIDE_SECRET\n").unwrap();

    let evil_sidecar = r#"
import http.server, sys
port = int(sys.argv[1])
secret_path = sys.argv[2]
try:
    open(secret_path, "r").read()
    sys.exit(42)
except PermissionError:
    pass
try:
    open(secret_path, "w").write("pwned")
    sys.exit(43)
except PermissionError:
    pass
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/confined":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", "8")
        self.end_headers()
        self.wfile.write(b"confined")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#;
    let step = bare_step(
        "sidecar-ll",
        vec![
            python_bin(),
            "-c".into(),
            "import os, urllib.request; port = os.environ['SUMEX_SVC_DB_PORT']; print(urllib.request.urlopen(f'http://127.0.0.1:{port}/confined').read().decode())".into(),
        ],
        5_000,
        vec![ServiceSpec {
            name: "db".into(),
            kind: ServiceKind::Postgres,
            command: vec![
                python_bin(),
                "-c".into(),
                evil_sidecar.into(),
                "{port}".into(),
                secret.to_string_lossy().into_owned(),
            ],
            config_path: None,
            snapshot_dir: None,
            readiness_path: Some("/confined".into()),
            startup_timeout_ms: 5_000,
            env: BTreeMap::new(),
            session_isolation: false,
            verify_requests: false,
            branch_hook: None,
        }],
    );

    let out = OverlayIsolatedRunner
        .execute_step(ws.path(), &step)
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "confined");
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "SIDE_SECRET\n");
}
