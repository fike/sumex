// SPDX-License-Identifier: Apache-2.0

use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn free_loopback_port() -> u16 {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        panic!("failed binding ephemeral loopback port");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("failed reading ephemeral loopback port");
    };
    addr.port()
}

fn server_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sumex-server")
}

fn worker_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sumex-worker")
}

#[test]
fn server_and_worker_fail_closed_on_invalid_or_secret_bearing_toml_configs() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.toml");
    let fake_tok = format!("tok_{}", "a".repeat(20));

    let s_missing = Command::new(server_bin())
        .args(["--config", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!s_missing.status.success());

    let w_missing = Command::new(worker_bin())
        .args(["--config", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!w_missing.status.success());

    let bad_ver = dir.path().join("bad-ver.toml");
    std::fs::write(&bad_ver, "version = 99\n").unwrap();
    let s_ver = Command::new(server_bin())
        .args(["--config", bad_ver.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!s_ver.status.success());
    assert!(String::from_utf8_lossy(&s_ver.stderr).contains("unsupported version 99"));

    let s_secret = dir.path().join("server-secret.toml");
    std::fs::write(
        &s_secret,
        format!("version = 1\nauth_token = \"{fake_tok}\"\n"),
    )
    .unwrap();
    let out_s = Command::new(server_bin())
        .args(["--config", s_secret.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_s.status.success());
    assert!(String::from_utf8_lossy(&out_s.stderr).contains("plaintext secret key"));

    let w_secret = dir.path().join("worker-secret.toml");
    std::fs::write(
        &w_secret,
        format!("version = 1\nsccache_remote_token = \"{fake_tok}\"\n"),
    )
    .unwrap();
    let out_w = Command::new(worker_bin())
        .args(["--config", w_secret.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_w.status.success());
    assert!(String::from_utf8_lossy(&out_w.stderr).contains("plaintext secret key"));

    let unknown = dir.path().join("unknown.toml");
    std::fs::write(&unknown, "version = 1\nbogus_key = 123\n").unwrap();
    let out_u = Command::new(worker_bin())
        .args(["--config", unknown.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_u.status.success());
    assert!(String::from_utf8_lossy(&out_u.stderr).contains("bogus_key"));
}

#[test]
fn env_variable_overrides_toml_config_and_sumex_config_env_works_for_both_binaries() {
    let dir = tempfile::tempdir().unwrap();
    let grpc_port = free_loopback_port();
    let http_port = free_loopback_port();

    // Non-loopback bind with allow_unauthenticated = true in TOML MUST still fail closed
    // when SUMEX_ALLOW_UNAUTHENTICATED=false overrides the TOML file via env.
    let s_cfg = dir.path().join("server.toml");
    std::fs::write(
        &s_cfg,
        format!(
            r#"
version = 1
grpc_addr = "0.0.0.0:{grpc_port}"
http_addr = "0.0.0.0:{http_port}"
data_dir = "{}"
allow_unauthenticated = true
"#,
            dir.path().join("data").display()
        ),
    )
    .unwrap();
    let out = Command::new(server_bin())
        .env("SUMEX_CONFIG", &s_cfg)
        .env("SUMEX_ALLOW_UNAUTHENTICATED", "false")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing unauthenticated non-loopback"),
        "expected env=false to override TOML true, got: {stderr}"
    );

    // Worker: non-loopback bind with allow_unauthenticated = true in TOML overridden by env=false.
    let w_port = free_loopback_port();
    let w_cfg = dir.path().join("worker.toml");
    std::fs::write(
        &w_cfg,
        format!(
            r#"
version = 1
listen_addr = "0.0.0.0:{w_port}"
data_dir = "{}"
allow_unauthenticated = true
"#,
            dir.path().join("wdata").display()
        ),
    )
    .unwrap();
    let w_out = Command::new(worker_bin())
        .env("SUMEX_CONFIG", &w_cfg)
        .env("SUMEX_ALLOW_UNAUTHENTICATED", "false")
        .output()
        .unwrap();
    assert!(!w_out.status.success());
    let w_stderr = String::from_utf8_lossy(&w_out.stderr);
    assert!(
        w_stderr.contains("refusing unauthenticated non-loopback"),
        "expected env=false to override worker TOML true, got: {w_stderr}"
    );
}

#[test]
fn server_and_worker_start_cleanly_from_toml_config() {
    let dir = tempfile::tempdir().unwrap();
    let grpc_port = free_loopback_port();
    let http_port = free_loopback_port();
    let s_cfg = dir.path().join("server-ok.toml");
    std::fs::write(
        &s_cfg,
        format!(
            r#"
version = 1
grpc_addr = "127.0.0.1:{grpc_port}"
http_addr = "127.0.0.1:{http_port}"
data_dir = "{}"
max_concurrent_runs = 4
gc_interval_secs = 0
scheduler_tick_secs = 0
"#,
            dir.path().join("sdata").display()
        ),
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&s_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut srv = Command::new(server_bin())
        .args(["--config", s_cfg.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", http_port)).is_ok() {
            ready = true;
            break;
        }
        if let Some(status) = srv.try_wait().unwrap() {
            let out = srv.wait_with_output().unwrap();
            panic!(
                "sumex-server exited early ({status}): {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = srv.kill();
    let _ = srv.wait();
    assert!(ready, "sumex-server failed to listen on port {http_port}");

    let w_port = free_loopback_port();
    let w_cfg = dir.path().join("worker-ok.toml");
    std::fs::write(
        &w_cfg,
        format!(
            r#"
version = 1
listen_addr = "127.0.0.1:{w_port}"
data_dir = "{}"
pool = "toml-pool"
max_slots = 2
"#,
            dir.path().join("wdata").display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&w_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut wrk = Command::new(worker_bin())
        .env("SUMEX_CONFIG", &w_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let w_deadline = Instant::now() + Duration::from_secs(10);
    let mut w_ready = false;
    while Instant::now() < w_deadline {
        if std::net::TcpStream::connect(("127.0.0.1", w_port)).is_ok() {
            w_ready = true;
            break;
        }
        if let Some(status) = wrk.try_wait().unwrap() {
            let out = wrk.wait_with_output().unwrap();
            panic!(
                "sumex-worker exited early ({status}): {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = wrk.kill();
    let _ = wrk.wait();
    assert!(w_ready, "sumex-worker failed to listen on port {w_port}");
}
