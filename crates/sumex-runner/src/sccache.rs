// SPDX-License-Identifier: Apache-2.0

//! Opt-in `sccache` compiler cache integration with Landlock read-only enforcement for
//! untrusted / `HIGH`-risk runs and per-step isolated Unix domain sockets.

use super::StepDispatchContext;
use super::sandbox::PreparedStepSandbox;
use super::sandbox::landlock::is_safe_landlock_derived_path;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::{IsolationTier, Stage, StepSpec};
use tokio::process::{Child, Command};
use tracing::{debug, warn};

const SCCACHE_IDLE_TIMEOUT_SECS: &str = "0";
const SCCACHE_START_TIMEOUT: Duration = Duration::from_secs(2);
const SCCACHE_START_POLL: Duration = Duration::from_millis(10);
const SCCACHE_STATS_TIMEOUT: Duration = Duration::from_secs(2);
const SCCACHE_STOP_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Configuration for worker-managed `sccache` compiler caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SccacheConfig {
    pub binary: PathBuf,
    pub cache_dir: PathBuf,
    pub max_size: String,
    pub force_read_only: bool,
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

/// Injects trusted runner-owned `RUSTC_WRAPPER` / `SCCACHE_*` environment variables and returns
/// a short-lived Unix socket tempdir guard that must outlive the step execution.
pub(crate) fn prepare_sccache_env(
    cfg: Option<&SccacheConfig>,
    step: &StepSpec,
    ctx: &StepDispatchContext,
    scoped_env: &mut BTreeMap<String, String>,
) -> Option<tempfile::TempDir> {
    let cfg = cfg?;
    let path_env = std::env::var("PATH").ok();
    let Some(bin_path) = resolve_sccache_binary(&cfg.binary, path_env.as_deref()) else {
        debug!(
            binary = %cfg.binary.display(),
            "sccache binary not found; proceeding without compiler cache wrapper"
        );
        return None;
    };
    let read_only = resolve_sccache_read_only(cfg, step, ctx);
    if !is_safe_landlock_derived_path(&cfg.cache_dir) {
        warn!(
            cache_dir = %cfg.cache_dir.display(),
            "rejected unsafe sccache cache directory"
        );
        return None;
    }
    if !read_only {
        if let Err(err) = std::fs::create_dir_all(&cfg.cache_dir) {
            warn!(
                cache_dir = %cfg.cache_dir.display(),
                error = %err,
                "failed creating sccache cache directory; proceeding without sccache"
            );
            return None;
        }
    } else if !cfg.cache_dir.is_dir() {
        debug!(
            cache_dir = %cfg.cache_dir.display(),
            "read-only sccache cache directory absent; skipping wrapper"
        );
        return None;
    }
    let canon_dir = std::fs::canonicalize(&cfg.cache_dir).ok()?;
    if !is_safe_landlock_derived_path(&canon_dir) {
        warn!(
            cache_dir = %canon_dir.display(),
            "rejected unsafe canonical sccache cache directory"
        );
        return None;
    }
    let sock_dir = tempfile::Builder::new()
        .prefix("sxsc-")
        .tempdir_in("/tmp")
        .or_else(|_| tempfile::Builder::new().prefix("sxsc-").tempdir())
        .ok()?;
    let sock_path = sock_dir.path().join("s.sock");
    if sock_path.as_os_str().len() >= MAX_UNIX_SOCKET_PATH_BYTES {
        warn!(
            sock_len = sock_path.as_os_str().len(),
            "sccache socket path exceeds safe SUN_LEN budget; skipping wrapper"
        );
        return None;
    }

    scoped_env.insert(
        "RUSTC_WRAPPER".to_string(),
        bin_path.to_string_lossy().into_owned(),
    );
    scoped_env.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());
    scoped_env.insert(
        "SCCACHE_DIR".to_string(),
        canon_dir.to_string_lossy().into_owned(),
    );
    scoped_env.insert(
        "SCCACHE_LOCAL_RW_MODE".to_string(),
        if read_only { "READ_ONLY" } else { "READ_WRITE" }.to_string(),
    );
    scoped_env.insert(
        "SCCACHE_SERVER_UDS".to_string(),
        sock_path.to_string_lossy().into_owned(),
    );
    scoped_env.insert(
        "SCCACHE_IDLE_TIMEOUT".to_string(),
        SCCACHE_IDLE_TIMEOUT_SECS.to_string(),
    );
    scoped_env.insert("SCCACHE_NO_DAEMON".to_string(), "1".to_string());
    if !read_only && is_valid_sccache_max_size(&cfg.max_size) {
        scoped_env.insert(
            "SCCACHE_CACHE_SIZE".to_string(),
            cfg.max_size.trim().to_string(),
        );
    }
    Some(sock_dir)
}

/// Removes runner-injected `RUSTC_WRAPPER` and `SCCACHE_*` vars when `sccache` fails to start.
pub(crate) fn strip_sccache_env(env: &mut BTreeMap<String, String>) {
    env.remove("RUSTC_WRAPPER");
    env.retain(|k, _| !k.starts_with("SCCACHE_"));
}

/// Per-step foreground `sccache` server spawned inside the step's kernel sandbox.
pub(crate) struct SccacheServerGuard {
    bin: PathBuf,
    sock_path: PathBuf,
    path_env: Option<String>,
    #[cfg(unix)]
    pg_guard: super::process::ProcessGroupGuard,
    child: Child,
}

impl SccacheServerGuard {
    pub(crate) async fn maybe_start(
        trusted_env: &BTreeMap<String, String>,
        sandbox: &Arc<PreparedStepSandbox>,
    ) -> Option<Self> {
        let bin = PathBuf::from(trusted_env.get("RUSTC_WRAPPER")?);
        let sock_path = PathBuf::from(trusted_env.get("SCCACHE_SERVER_UDS")?);
        let path_env = trusted_env.get("PATH").cloned();

        let mut cmd = Command::new(&bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .env_clear()
            .envs(trusted_env)
            .env("SCCACHE_START_SERVER", "1")
            .env("SCCACHE_NO_DAEMON", "1");
        #[cfg(unix)]
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        if sandbox.has_pre_exec_hooks() {
            let sandbox_for_child = Arc::clone(sandbox);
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

        let deadline = Instant::now() + SCCACHE_START_TIMEOUT;
        loop {
            #[cfg(unix)]
            let ready = std::os::unix::net::UnixStream::connect(&sock_path).is_ok();
            #[cfg(not(unix))]
            let ready = sock_path.exists();
            if ready {
                return Some(Self {
                    bin,
                    sock_path,
                    path_env,
                    #[cfg(unix)]
                    pg_guard,
                    child,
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

    pub(crate) async fn collect_stats_and_stop(mut self, collect_stats: bool) -> SccacheStats {
        let sock_str = self.sock_path.to_string_lossy().into_owned();
        let stats = if collect_stats {
            let mut stats_cmd = Command::new(&self.bin);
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
            if let Some(ref path) = self.path_env {
                stats_cmd.env("PATH", path);
            }
            match tokio::time::timeout(SCCACHE_STATS_TIMEOUT, stats_cmd.output()).await {
                Ok(Ok(out)) if out.status.success() => {
                    parse_sccache_stats_json(&out.stdout).unwrap_or_default()
                }
                _ => SccacheStats::default(),
            }
        } else {
            SccacheStats::default()
        };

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
            services: vec![],
        }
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
            cache_dir: tmp.path().join("cache"),
            max_size: "10G".into(),
            force_read_only: false,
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
        let script = r#"#!/bin/sh
if [ "${SCCACHE_START_SERVER:-0}" = "1" ]; then
  if [ -n "${SCCACHE_DIR:-}" ]; then
    if printf 'w\n' > "${SCCACHE_DIR}/probe-${SCCACHE_LOCAL_RW_MODE}.txt" 2>/dev/null; then
      printf 'writable\n' > "${SCCACHE_DIR}/status.txt" 2>/dev/null || true
    else
      printf 'readonly\n' > "${TMPDIR:-/tmp}/sumex-sccache-probe" 2>/dev/null || true
    fi
  fi
  PY=/usr/bin/python3
  [ -x "$PY" ] || PY=python3
  exec "$PY" -c 'import os, signal, socket, sys
p = os.environ["SCCACHE_SERVER_UDS"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p); s.listen(8); s.settimeout(0.1)
run = True
def stop(*_):
    global run
    run = False
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
while run and os.path.exists(p):
    try:
        c, _ = s.accept(); c.close()
    except socket.timeout:
        pass
    except OSError:
        break
s.close()
if os.path.exists(p):
    os.unlink(p)
'
fi
if [ "${1:-}" = "--show-stats" ]; then
  printf '{"stats":{"cache_hits":{"counts":{"Rust":9}},"cache_misses":{"counts":{"Rust":3}}}}\n'
  exit 0
fi
if [ "${1:-}" = "--stop-server" ]; then
  rm -f "${SCCACHE_SERVER_UDS}"
  exit 0
fi
exit 0
"#;
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = SccacheConfig {
            binary: fake_bin.clone(),
            cache_dir: cache_dir.clone(),
            max_size: "4G".into(),
            force_read_only: false,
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
        assert!(cache_dir.join("probe-READ_WRITE.txt").exists());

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
                !cache_dir.join("probe-READ_ONLY.txt").exists(),
                "Landlock must block writes to SCCACHE_DIR in READ_ONLY mode"
            );
        }

        // 3. Reject unsafe cache_dir ("/") and missing read-only cache_dir.
        let mut env = BTreeMap::new();
        let bad_cfg = SccacheConfig {
            binary: fake_bin.clone(),
            cache_dir: PathBuf::from("/"),
            max_size: "1G".into(),
            force_read_only: false,
        };
        assert!(prepare_sccache_env(Some(&bad_cfg), &ro_step, &trusted_ctx, &mut env).is_none());
        let missing_ro = SccacheConfig {
            binary: fake_bin,
            cache_dir: tmp.path().join("does-not-exist"),
            max_size: "1G".into(),
            force_read_only: true,
        };
        assert!(prepare_sccache_env(Some(&missing_ro), &ro_step, &trusted_ctx, &mut env).is_none());
        assert!(env.is_empty());

        // 4. Graceful fallback when sccache exits immediately without creating socket.
        let fail_bin = tmp.path().join("bad-sccache");
        std::fs::write(&fail_bin, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fail_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fail_cfg = SccacheConfig {
            binary: fail_bin,
            cache_dir,
            max_size: "1G".into(),
            force_read_only: false,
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
        let script = r#"#!/bin/sh
if [ "${SCCACHE_START_SERVER:-0}" = "1" ]; then
  PY=/usr/bin/python3
  [ -x "$PY" ] || PY=python3
  exec "$PY" -c 'import os, signal, socket
p = os.environ["SCCACHE_SERVER_UDS"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p); s.listen(8); s.settimeout(0.1)
run = True
def stop(*_):
    global run
    run = False
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
while run and os.path.exists(p):
    try:
        c, _ = s.accept(); c.close()
    except socket.timeout:
        pass
    except OSError:
        break
s.close()
if os.path.exists(p):
    os.unlink(p)
'
fi
if [ "${1:-}" = "--show-stats" ]; then
  printf '{"stats":{"cache_hits":5,"cache_misses":2}}\n'
  exit 1
fi
if [ "${1:-}" = "--stop-server" ]; then
  rm -f "${SCCACHE_SERVER_UDS}"
  exit 0
fi
exit 0
"#;
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = SccacheConfig {
            binary: fake_bin,
            cache_dir,
            max_size: "1G".into(),
            force_read_only: false,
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
        let script = format!(
            r#"#!/bin/sh
if [ "${{SCCACHE_START_SERVER:-0}}" = "1" ]; then
  PY=/usr/bin/python3
  [ -x "$PY" ] || PY=python3
  exec "$PY" -c 'import os, signal, socket
p = os.environ["SCCACHE_SERVER_UDS"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p); s.listen(8); s.settimeout(0.1)
run = True
def stop(*_):
    global run
    run = False
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
while run and os.path.exists(p):
    try:
        c, _ = s.accept(); c.close()
    except socket.timeout:
        pass
    except OSError:
        break
s.close()
if os.path.exists(p):
    os.unlink(p)
'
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
            cache_dir,
            max_size: "1G".into(),
            force_read_only: false,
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
}
