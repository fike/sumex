// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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

fn read_log_tail(path: &Path) -> String {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return "<unavailable>".into();
    };
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.len().saturating_sub(40);
    lines.get(start..).unwrap_or_default().join("\n")
}

fn wait_for_logged_addr(
    child: &mut Child,
    label: &str,
    field: &str,
    stdout_path: &Path,
    stderr_path: &Path,
) -> std::net::SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "{label} exited early ({status});\nstdout:\n{}\nstderr:\n{}",
                read_log_tail(stdout_path),
                read_log_tail(stderr_path)
            );
        }
        if let Some(addr_str) = extract_log_field(stdout_path, field) {
            return addr_str
                .parse()
                .unwrap_or_else(|e| panic!("invalid {field}={addr_str:?} from {label}: {e}"));
        }
        assert!(
            Instant::now() < deadline,
            "{label} failed to log {field} within 10s;\nstdout:\n{}\nstderr:\n{}",
            read_log_tail(stdout_path),
            read_log_tail(stderr_path)
        );
        std::thread::sleep(Duration::from_millis(25));
    }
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

    // Non-loopback bind with allow_unauthenticated = true in TOML MUST still fail closed
    // when SUMEX_ALLOW_UNAUTHENTICATED=false overrides the TOML file via env.
    let s_cfg = dir.path().join("server.toml");
    std::fs::write(
        &s_cfg,
        format!(
            r#"
version = 1
grpc_addr = "0.0.0.0:0"
http_addr = "0.0.0.0:0"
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
    let w_cfg = dir.path().join("worker.toml");
    std::fs::write(
        &w_cfg,
        format!(
            r#"
version = 1
listen_addr = "0.0.0.0:0"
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
    let s_cfg = dir.path().join("server-ok.toml");
    std::fs::write(
        &s_cfg,
        format!(
            r#"
version = 1
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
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

    let s_stdout_path = dir.path().join("server.stdout.log");
    let s_stderr_path = dir.path().join("server.stderr.log");
    let s_stdout = std::fs::File::create(&s_stdout_path).unwrap();
    let s_stderr = std::fs::File::create(&s_stderr_path).unwrap();
    let mut srv = ChildGuard {
        child: Command::new(server_bin())
            .env("RUST_LOG", "info")
            .args(["--config", s_cfg.to_str().unwrap()])
            .stdout(Stdio::from(s_stdout))
            .stderr(Stdio::from(s_stderr))
            .spawn()
            .unwrap(),
    };

    let bound_http = wait_for_logged_addr(
        &mut srv.child,
        "sumex-server",
        "http_addr",
        &s_stdout_path,
        &s_stderr_path,
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(bound_http).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(srv);
    assert!(ready, "sumex-server failed to listen on {bound_http}");

    let w_cfg = dir.path().join("worker-ok.toml");
    std::fs::write(
        &w_cfg,
        format!(
            r#"
version = 1
listen_addr = "127.0.0.1:0"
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

    let w_stdout_path = dir.path().join("worker.stdout.log");
    let w_stderr_path = dir.path().join("worker.stderr.log");
    let w_stdout = std::fs::File::create(&w_stdout_path).unwrap();
    let w_stderr = std::fs::File::create(&w_stderr_path).unwrap();
    let mut wrk = ChildGuard {
        child: Command::new(worker_bin())
            .env("RUST_LOG", "info")
            .env("SUMEX_CONFIG", &w_cfg)
            .stdout(Stdio::from(w_stdout))
            .stderr(Stdio::from(w_stderr))
            .spawn()
            .unwrap(),
    };

    let bound_worker = wait_for_logged_addr(
        &mut wrk.child,
        "sumex-worker",
        "listen_addr",
        &w_stdout_path,
        &w_stderr_path,
    );
    let w_deadline = Instant::now() + Duration::from_secs(10);
    let mut w_ready = false;
    while Instant::now() < w_deadline {
        if std::net::TcpStream::connect(bound_worker).is_ok() {
            w_ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(wrk);
    assert!(w_ready, "sumex-worker failed to listen on {bound_worker}");
}
