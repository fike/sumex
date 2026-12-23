// SPDX-License-Identifier: Apache-2.0

//! Optional Sigstore Cosign / DSSE signing for SLSA v1.0 provenance statements
//! with automatic Rekor v2 -> RFC 3161 TSA failover.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use sumex_core::Stage;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Maximum signed Cosign bundle size accepted back from the CLI (`2 MiB`).
pub const MAX_PROVENANCE_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
const MAX_COSIGN_STDERR_BYTES: u64 = 65_536;
/// Default Sigstore public RFC 3161 Timestamp Authority URL used on TSA failover.
pub const DEFAULT_SIGSTORE_TSA_URL: &str = "https://timestamp.sigstore.dev/api/v1/timestamp";

/// Signing mode controlling how SLSA v1.0 statements are cryptographically attested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProvenanceSigningMode {
    #[default]
    Disabled,
    CosignKeyless,
    CosignKey,
}

impl ProvenanceSigningMode {
    /// Parses a CLI/env signing mode (`disabled`/`off`, `cosign-keyless`, `cosign-key`).
    pub fn parse_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "none" => Some(Self::Disabled),
            "cosign-keyless" | "cosign_keyless" | "keyless" => Some(Self::CosignKeyless),
            "cosign-key" | "cosign_key" | "key" => Some(Self::CosignKey),
            _ => None,
        }
    }

    /// Returns the canonical kebab-case identifier used in CLI flags and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::CosignKeyless => "cosign-keyless",
            Self::CosignKey => "cosign-key",
        }
    }
}

/// Operator configuration for optional Cosign/DSSE provenance signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceSigningConfig {
    pub mode: ProvenanceSigningMode,
    pub cosign_bin: PathBuf,
    pub key_path: Option<PathBuf>,
    pub stages: Vec<Stage>,
    pub tsa_url: Option<String>,
    pub rekor_url: Option<String>,
    pub fail_closed: bool,
    pub timeout: Duration,
}

impl Default for ProvenanceSigningConfig {
    fn default() -> Self {
        Self {
            mode: ProvenanceSigningMode::Disabled,
            cosign_bin: PathBuf::from("cosign"),
            key_path: None,
            stages: vec![Stage::PostMerge, Stage::Release],
            tsa_url: None,
            rekor_url: None,
            fail_closed: false,
            timeout: Duration::from_secs(30),
        }
    }
}

/// Signed Sigstore bundle produced by [`sign_slsa_statement_with_cosign`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedProvenanceOutcome {
    pub bundle_bytes: Vec<u8>,
    pub used_tsa_failover: bool,
}

fn is_valid_signing_endpoint_url(raw: &str) -> bool {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        ipv6
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if is_https {
        !host.is_empty()
    } else {
        matches!(host, "127.0.0.1" | "localhost" | "::1")
    }
}

/// Validates provenance signing URLs, required key path, and timeout settings.
pub fn validate_provenance_signing_config(cfg: &ProvenanceSigningConfig) -> Result<()> {
    if cfg.timeout.is_zero() {
        bail!("provenance signing timeout must be non-zero");
    }
    if cfg.mode == ProvenanceSigningMode::CosignKey {
        let missing = cfg
            .key_path
            .as_deref()
            .is_none_or(|p| p.as_os_str().is_empty());
        if missing {
            bail!("--provenance-cosign-key is required when --provenance-signing=cosign-key");
        }
    }
    if let Some(ref url) = cfg.tsa_url
        && !is_valid_signing_endpoint_url(url)
    {
        bail!(
            "invalid --provenance-tsa-url '{url}': must be https:// or loopback http:// without userinfo"
        );
    }
    if let Some(ref url) = cfg.rekor_url
        && !is_valid_signing_endpoint_url(url)
    {
        bail!(
            "invalid --provenance-rekor-url '{url}': must be https:// or loopback http:// without userinfo"
        );
    }
    Ok(())
}

/// Returns `true` when `run_stages` and `final_state` qualify for provenance signing.
pub fn should_sign_run(
    cfg: &ProvenanceSigningConfig,
    run_stages: &[Stage],
    final_state: &str,
) -> bool {
    cfg.mode != ProvenanceSigningMode::Disabled
        && final_state == "PASSED"
        && run_stages.iter().any(|s| cfg.stages.contains(s))
}

/// Builds the explicit `cosign sign-blob` argument vector (zero shell interpolation).
pub fn build_cosign_sign_args(
    cfg: &ProvenanceSigningConfig,
    statement_path: &Path,
    bundle_path: &Path,
    tsa_failover: bool,
) -> Vec<String> {
    let mut args = vec![
        "sign-blob".to_string(),
        "--yes".to_string(),
        "--bundle".to_string(),
        bundle_path.to_string_lossy().into_owned(),
    ];
    if tsa_failover {
        args.push("--tlog-upload=false".to_string());
        if let Some(ref tsa) = cfg.tsa_url {
            args.push("--timestamp-server-url".to_string());
            args.push(tsa.clone());
        }
    } else {
        if cfg.mode == ProvenanceSigningMode::CosignKeyless {
            args.push("--new-bundle-format".to_string());
        }
        if let Some(ref rekor) = cfg.rekor_url {
            args.push("--rekor-url".to_string());
            args.push(rekor.clone());
        }
        if let Some(ref tsa) = cfg.tsa_url {
            args.push("--timestamp-server-url".to_string());
            args.push(tsa.clone());
        }
    }
    if cfg.mode == ProvenanceSigningMode::CosignKey
        && let Some(ref key_path) = cfg.key_path
    {
        args.push("--key".to_string());
        args.push(key_path.to_string_lossy().into_owned());
    }
    args.push(statement_path.to_string_lossy().into_owned());
    args
}

/// Returns `true` when `stderr` reflects a transient Rekor/tlog failure eligible for TSA failover.
pub fn is_rekor_failover_eligible(cfg: &ProvenanceSigningConfig, stderr: &str) -> bool {
    if cfg.tsa_url.is_none() {
        return false;
    }
    let lower = stderr.to_ascii_lowercase();
    [
        "rekor",
        "tlog",
        "transparency",
        "503",
        "502",
        "504",
        "timeout",
        "connection refused",
        "connection reset",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

/// Environment variables forwarded to the `cosign` child process.
/// All other process variables (including Sumex auth tokens and unrelated cloud secrets) are cleared.
const COSIGN_ALLOWED_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "COSIGN_PASSWORD",
    "COSIGN_YES",
    "SIGSTORE_ID_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
];

pub(crate) fn build_cosign_env_with<F>(lookup: F) -> Vec<(String, String)>
where
    F: Fn(&str) -> Option<String>,
{
    let mut env = Vec::new();
    for key in COSIGN_ALLOWED_ENV_VARS {
        if let Some(val) = lookup(key)
            && !val.is_empty()
        {
            env.push(((*key).to_string(), val));
        }
    }
    env
}

async fn run_cosign_once(
    cfg: &ProvenanceSigningConfig,
    statement_path: &Path,
    bundle_path: &Path,
    tsa_failover: bool,
) -> Result<(bool, String)> {
    let args = build_cosign_sign_args(cfg, statement_path, bundle_path, tsa_failover);
    let cosign_env = build_cosign_env_with(|k| std::env::var(k).ok());
    let mut cmd = Command::new(&cfg.cosign_bin);
    cmd.args(&args)
        .env_clear()
        .envs(cosign_env)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = sumex_runner::retry_spawn_on_etxtbsy(|| cmd.spawn())
        .await
        .with_context(|| {
            format!(
                "failed to spawn cosign binary '{}'",
                cfg.cosign_bin.display()
            )
        })?;
    let stderr_pipe = child.stderr.take();
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining =
                            (MAX_COSIGN_STDERR_BYTES as usize).saturating_sub(buf.len());
                        if let Some(slice) = chunk.get(..n.min(remaining)) {
                            buf.extend_from_slice(slice);
                        }
                    }
                }
            }
        }
        buf
    });
    let status = match tokio::time::timeout(cfg.timeout, child.wait()).await {
        Ok(res) => res.context("failed awaiting cosign process")?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stderr_task.abort();
            bail!(
                "cosign provenance signing timed out after {}ms",
                cfg.timeout.as_millis()
            );
        }
    };
    let stderr_buf = stderr_task.await.unwrap_or_default();
    let stderr_str = String::from_utf8_lossy(&stderr_buf).into_owned();
    Ok((status.success(), stderr_str))
}

fn read_and_validate_bundle(path: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).context("stat cosign bundle output")?;
    if !meta.is_file() {
        bail!("cosign bundle output must be a regular non-symlink file");
    }
    if meta.len() > MAX_PROVENANCE_BUNDLE_BYTES as u64 {
        bail!(
            "cosign bundle output ({} bytes) exceeds maximum allowed size ({MAX_PROVENANCE_BUNDLE_BYTES} bytes)",
            meta.len()
        );
    }
    let bytes = std::fs::read(path).context("read cosign bundle output")?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&bytes).context("cosign bundle output is not valid JSON")?;
    if !parsed.is_object() {
        bail!("cosign bundle output must be a JSON object");
    }
    Ok(bytes)
}

/// Signs `statement_bytes` using `cosign sign-blob`, retrying once with RFC 3161 TSA failover
/// (`--tlog-upload=false --timestamp-server-url`) when Rekor fails transiently.
pub async fn sign_slsa_statement_with_cosign(
    cfg: &ProvenanceSigningConfig,
    statement_bytes: &[u8],
) -> Result<SignedProvenanceOutcome> {
    validate_provenance_signing_config(cfg)?;
    let tmp = tempfile::Builder::new()
        .prefix("sumex-cosign-")
        .tempdir()
        .context("create temp dir for cosign signing")?;
    let stmt_path = tmp.path().join("statement.slsa.json");
    let bundle_path = tmp.path().join("statement.sigstore.json");
    write_private_file(&stmt_path, statement_bytes).context("write SLSA statement temp file")?;

    let (ok, primary_err) = run_cosign_once(cfg, &stmt_path, &bundle_path, false).await?;
    let used_tsa_failover = if ok {
        false
    } else if is_rekor_failover_eligible(cfg, &primary_err) {
        let _ = std::fs::remove_file(&bundle_path);
        let (retry_ok, retry_err) = run_cosign_once(cfg, &stmt_path, &bundle_path, true).await?;
        if !retry_ok {
            bail!(
                "cosign signing failed on primary ({}) and TSA failover ({})",
                primary_err.trim(),
                retry_err.trim()
            );
        }
        true
    } else {
        bail!("cosign signing failed: {}", primary_err.trim());
    };

    let bundle_bytes = read_and_validate_bundle(&bundle_path)?;
    Ok(SignedProvenanceOutcome {
        bundle_bytes,
        used_tsa_failover,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn python_bin() -> &'static str {
        if Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            "python3"
        }
    }

    fn write_mock_cosign(dir: &Path, script_body: &str) -> PathBuf {
        use std::io::Write;
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let p = dir.join(format!("mock-cosign-{id}"));
        let tmp = dir.join(format!("mock-cosign-{id}.tmp"));
        let full = format!("#!{}\n{script_body}", python_bin());
        {
            let mut f = std::fs::File::create(&tmp).unwrap();
            f.write_all(full.as_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::rename(&tmp, &p).unwrap();
        p
    }

    #[test]
    fn parses_modes_and_validates_signing_config() {
        assert_eq!(
            ProvenanceSigningMode::parse_opt("disabled"),
            Some(ProvenanceSigningMode::Disabled)
        );
        assert_eq!(
            ProvenanceSigningMode::parse_opt("off"),
            Some(ProvenanceSigningMode::Disabled)
        );
        assert_eq!(
            ProvenanceSigningMode::parse_opt("cosign-keyless"),
            Some(ProvenanceSigningMode::CosignKeyless)
        );
        assert_eq!(
            ProvenanceSigningMode::parse_opt("key"),
            Some(ProvenanceSigningMode::CosignKey)
        );
        assert_eq!(ProvenanceSigningMode::parse_opt("bogus"), None);
        assert_eq!(ProvenanceSigningMode::Disabled.as_str(), "disabled");
        assert_eq!(
            ProvenanceSigningMode::CosignKeyless.as_str(),
            "cosign-keyless"
        );
        assert_eq!(ProvenanceSigningMode::CosignKey.as_str(), "cosign-key");

        let default_cfg = ProvenanceSigningConfig::default();
        assert!(validate_provenance_signing_config(&default_cfg).is_ok());

        let zero_timeout = ProvenanceSigningConfig {
            timeout: Duration::ZERO,
            ..default_cfg.clone()
        };
        assert!(validate_provenance_signing_config(&zero_timeout).is_err());

        let key_missing = ProvenanceSigningConfig {
            mode: ProvenanceSigningMode::CosignKey,
            ..default_cfg.clone()
        };
        assert!(validate_provenance_signing_config(&key_missing).is_err());

        let key_empty = ProvenanceSigningConfig {
            mode: ProvenanceSigningMode::CosignKey,
            key_path: Some(PathBuf::new()),
            ..default_cfg.clone()
        };
        assert!(validate_provenance_signing_config(&key_empty).is_err());

        let key_ok = ProvenanceSigningConfig {
            mode: ProvenanceSigningMode::CosignKey,
            key_path: Some(PathBuf::from("cosign.key")),
            tsa_url: Some("http://[::1]:8080/ts".into()),
            rekor_url: Some("https://rekor.sigstore.dev".into()),
            ..default_cfg.clone()
        };
        assert!(validate_provenance_signing_config(&key_ok).is_ok());

        for bad_url in [
            "ftp://example.com",
            "http://evil.example/ts",
            "https://user:pass@example.com/ts",
            "https://:443/ts",
            "https://[::1/ts",
            "https://[::1]evil",
            "https://example.com/a b",
            "https://example.com/a\nb",
        ] {
            let bad_tsa = ProvenanceSigningConfig {
                tsa_url: Some(bad_url.into()),
                ..default_cfg.clone()
            };
            assert!(
                validate_provenance_signing_config(&bad_tsa).is_err(),
                "expected bad tsa url: {bad_url}"
            );
            let bad_rekor = ProvenanceSigningConfig {
                rekor_url: Some(bad_url.into()),
                ..default_cfg.clone()
            };
            assert!(
                validate_provenance_signing_config(&bad_rekor).is_err(),
                "expected bad rekor url: {bad_url}"
            );
        }
    }

    #[test]
    fn evaluates_should_sign_run_argv_and_failover_eligibility() {
        let disabled = ProvenanceSigningConfig::default();
        assert!(!should_sign_run(&disabled, &[Stage::Release], "PASSED"));

        let keyless = ProvenanceSigningConfig {
            mode: ProvenanceSigningMode::CosignKeyless,
            rekor_url: Some("https://rekor.example".into()),
            tsa_url: Some("https://tsa.example/ts".into()),
            ..disabled
        };
        assert!(should_sign_run(&keyless, &[Stage::Release], "PASSED"));
        assert!(should_sign_run(
            &keyless,
            &[Stage::PrePr, Stage::PostMerge],
            "PASSED"
        ));
        assert!(!should_sign_run(&keyless, &[Stage::PrePr], "PASSED"));
        assert!(!should_sign_run(&keyless, &[Stage::Release], "FAILED"));

        let stmt = Path::new("/tmp/s.json");
        let bundle = Path::new("/tmp/b.json");
        let primary_args = build_cosign_sign_args(&keyless, stmt, bundle, false);
        assert!(primary_args.contains(&"--new-bundle-format".to_string()));
        assert!(primary_args.contains(&"--rekor-url".to_string()));
        assert!(primary_args.contains(&"--timestamp-server-url".to_string()));
        assert!(!primary_args.contains(&"--tlog-upload=false".to_string()));

        let failover_args = build_cosign_sign_args(&keyless, stmt, bundle, true);
        assert!(failover_args.contains(&"--tlog-upload=false".to_string()));
        assert!(failover_args.contains(&"--timestamp-server-url".to_string()));
        assert!(!failover_args.contains(&"--new-bundle-format".to_string()));
        assert!(!failover_args.contains(&"--rekor-url".to_string()));

        let key_cfg = ProvenanceSigningConfig {
            mode: ProvenanceSigningMode::CosignKey,
            key_path: Some(PathBuf::from("/k/cosign.key")),
            tsa_url: None,
            rekor_url: None,
            ..keyless.clone()
        };
        let key_args = build_cosign_sign_args(&key_cfg, stmt, bundle, false);
        assert!(key_args.contains(&"--key".to_string()));
        assert!(key_args.contains(&"/k/cosign.key".to_string()));
        assert!(!key_args.contains(&"--new-bundle-format".to_string()));

        assert!(is_rekor_failover_eligible(
            &keyless,
            "Rekor upload HTTP 503 Service Unavailable"
        ));
        assert!(is_rekor_failover_eligible(
            &keyless,
            "connection refused talking to tlog"
        ));
        assert!(!is_rekor_failover_eligible(&keyless, "invalid private key"));
        assert!(!is_rekor_failover_eligible(
            &key_cfg,
            "rekor 503 service unavailable"
        ));
    }

    #[tokio::test]
    async fn signs_with_cosign_and_handles_rekor_to_tsa_failover_and_errors() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Primary succeeds directly.
        let ok_bin = write_mock_cosign(
            dir.path(),
            r#"
import json, sys
args = sys.argv[1:]
bundle_path = args[args.index("--bundle") + 1]
with open(bundle_path, "w") as f:
    json.dump({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "args": args}, f)
"#,
        );
        let cfg_ok = ProvenanceSigningConfig {
            mode: ProvenanceSigningMode::CosignKeyless,
            cosign_bin: ok_bin,
            tsa_url: Some("https://tsa.example/ts".into()),
            ..ProvenanceSigningConfig::default()
        };
        let out = sign_slsa_statement_with_cosign(&cfg_ok, b"{\"ok\":true}")
            .await
            .unwrap();
        assert!(!out.used_tsa_failover);
        let parsed: serde_json::Value = serde_json::from_slice(&out.bundle_bytes).unwrap();
        assert!(
            parsed["args"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "--new-bundle-format")
        );

        // 2. Primary fails with Rekor 503 -> automatic TSA failover succeeds.
        let fo_bin = write_mock_cosign(
            dir.path(),
            r#"
import json, sys
args = sys.argv[1:]
if "--tlog-upload=false" not in args:
    sys.stderr.write("error: Rekor returned 503\n")
    sys.exit(1)
bundle_path = args[args.index("--bundle") + 1]
with open(bundle_path, "w") as f:
    json.dump({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "failover": True, "args": args}, f)
"#,
        );
        let mut cfg_fo = cfg_ok.clone();
        cfg_fo.cosign_bin = fo_bin;
        let out_fo = sign_slsa_statement_with_cosign(&cfg_fo, b"{\"ok\":true}")
            .await
            .unwrap();
        assert!(out_fo.used_tsa_failover);
        let parsed_fo: serde_json::Value = serde_json::from_slice(&out_fo.bundle_bytes).unwrap();
        assert_eq!(parsed_fo["failover"], true);

        // 3. Hard failure (not failover-eligible), invalid JSON, non-object JSON, and timeout.
        let fail_bin = write_mock_cosign(
            dir.path(),
            "import sys\nsys.stderr.write('bad key format\\n')\nsys.exit(2)\n",
        );
        let mut cfg_fail = cfg_ok.clone();
        cfg_fail.cosign_bin = fail_bin;
        let err_fail = sign_slsa_statement_with_cosign(&cfg_fail, b"{}")
            .await
            .unwrap_err();
        assert!(err_fail.to_string().contains("bad key format"));

        let retry_fail_bin = write_mock_cosign(
            dir.path(),
            "import sys\nsys.stderr.write('rekor 503\\n')\nsys.exit(1)\n",
        );
        let mut cfg_rf = cfg_ok.clone();
        cfg_rf.cosign_bin = retry_fail_bin;
        let err_rf = sign_slsa_statement_with_cosign(&cfg_rf, b"{}")
            .await
            .unwrap_err();
        assert!(err_rf.to_string().contains("TSA failover"));

        let bad_json_bin = write_mock_cosign(
            dir.path(),
            r#"
import sys
args = sys.argv[1:]
open(args[args.index("--bundle") + 1], "w").write("[]")
"#,
        );
        let mut cfg_bj = cfg_ok.clone();
        cfg_bj.cosign_bin = bad_json_bin;
        assert!(
            sign_slsa_statement_with_cosign(&cfg_bj, b"{}")
                .await
                .is_err()
        );

        let slow_bin = write_mock_cosign(dir.path(), "import time\ntime.sleep(5)\n");
        let cfg_slow = ProvenanceSigningConfig {
            cosign_bin: slow_bin,
            timeout: Duration::from_millis(100),
            ..cfg_ok.clone()
        };
        assert!(
            sign_slsa_statement_with_cosign(&cfg_slow, b"{}")
                .await
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );

        let noisy_bin = write_mock_cosign(
            dir.path(),
            "import sys\nsys.stderr.write('e' * 80000)\nsys.exit(1)\n",
        );
        let cfg_noisy = ProvenanceSigningConfig {
            cosign_bin: noisy_bin,
            ..cfg_ok
        };
        let (noisy_ok, noisy_err) = run_cosign_once(
            &cfg_noisy,
            &dir.path().join("s.json"),
            &dir.path().join("b.json"),
            false,
        )
        .await
        .unwrap();
        assert!(!noisy_ok);
        assert_eq!(noisy_err.len(), MAX_COSIGN_STDERR_BYTES as usize);
    }

    #[test]
    fn hardens_endpoint_urls_private_file_permissions_and_bundle_validation() {
        assert_eq!(MAX_PROVENANCE_BUNDLE_BYTES, 2_097_152);
        for good_url in [
            "http://127.0.0.1:8080/ts",
            "http://localhost/ts",
            "http://[::1]:8080/ts",
            "https://rekor.sigstore.dev",
        ] {
            assert!(
                is_valid_signing_endpoint_url(good_url),
                "expected valid url: {good_url}"
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let priv_path = dir.path().join("statement.slsa.json");
        write_private_file(&priv_path, b"secret-stmt").unwrap();
        assert_eq!(std::fs::read(&priv_path).unwrap(), b"secret-stmt");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Exact boundary object (MAX_PROVENANCE_BUNDLE_BYTES) is accepted.
        let prefix = b"{\"a\":\"";
        let suffix = b"\"}";
        let mut exact_buf = vec![b'x'; MAX_PROVENANCE_BUNDLE_BYTES];
        exact_buf[..prefix.len()].copy_from_slice(prefix);
        let tail_start = MAX_PROVENANCE_BUNDLE_BYTES - suffix.len();
        exact_buf[tail_start..].copy_from_slice(suffix);
        let exact_path = dir.path().join("exact.json");
        std::fs::write(&exact_path, &exact_buf).unwrap();
        assert_eq!(
            read_and_validate_bundle(&exact_path).unwrap().len(),
            MAX_PROVENANCE_BUNDLE_BYTES
        );

        // One byte over MAX_PROVENANCE_BUNDLE_BYTES is rejected.
        let mut over_buf = vec![b'x'; MAX_PROVENANCE_BUNDLE_BYTES + 1];
        over_buf[..prefix.len()].copy_from_slice(prefix);
        let over_tail = over_buf.len() - suffix.len();
        over_buf[over_tail..].copy_from_slice(suffix);
        let over_path = dir.path().join("over.json");
        std::fs::write(&over_path, &over_buf).unwrap();
        assert!(read_and_validate_bundle(&over_path).is_err());

        // Malformed JSON and non-regular files (directory, symlink) are rejected.
        let bad_json_path = dir.path().join("bad.json");
        std::fs::write(&bad_json_path, b"not-json").unwrap();
        assert!(read_and_validate_bundle(&bad_json_path).is_err());

        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        assert!(read_and_validate_bundle(&subdir).is_err());

        #[cfg(unix)]
        {
            let link_path = dir.path().join("link.json");
            std::os::unix::fs::symlink(&exact_path, &link_path).unwrap();
            assert!(read_and_validate_bundle(&link_path).is_err());
        }
    }

    #[test]
    fn wave_a2_cosign_env_allowlist_strips_unrelated_secrets_and_empty_values() {
        let dyn_auth = format!("tok_{}", "a".repeat(24));
        let dyn_gh = format!("ghp_{}", "b".repeat(36));
        let dyn_aws = format!("secret_{}", "c".repeat(20));
        let fake_env = |key: &str| -> Option<String> {
            match key {
                "PATH" => Some("/usr/bin:/bin".into()),
                "HOME" => Some("/tmp/home".into()),
                "TMPDIR" => Some(String::new()),
                "COSIGN_YES" => Some("true".into()),
                "SIGSTORE_ID_TOKEN" => Some("oidc-token".into()),
                "SUMEX_AUTH_TOKEN" => Some(dyn_auth.clone()),
                "SUMEX_GITHUB_TOKEN" => Some(dyn_gh.clone()),
                "AWS_SECRET_ACCESS_KEY" => Some(dyn_aws.clone()),
                _ => None,
            }
        };
        let built = build_cosign_env_with(fake_env);
        assert!(built.contains(&("PATH".to_string(), "/usr/bin:/bin".to_string())));
        assert!(built.contains(&("HOME".to_string(), "/tmp/home".to_string())));
        assert!(built.contains(&("COSIGN_YES".to_string(), "true".to_string())));
        assert!(built.contains(&("SIGSTORE_ID_TOKEN".to_string(), "oidc-token".to_string())));
        assert!(!built.iter().any(|(k, _)| k == "TMPDIR"));
        assert!(!built.iter().any(|(k, _)| k == "SUMEX_AUTH_TOKEN"));
        assert!(!built.iter().any(|(k, _)| k == "SUMEX_GITHUB_TOKEN"));
        assert!(!built.iter().any(|(k, _)| k == "AWS_SECRET_ACCESS_KEY"));
    }
}
