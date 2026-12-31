// SPDX-License-Identifier: Apache-2.0

//! Shared CLI enums, security checks, sandbox helpers, and signal handling for
//! `sumex-server` and `sumex-worker`.

use anyhow::Result;
use clap::ValueEnum;
use serde::Deserialize;
use std::path::PathBuf;
use sumex_runner::{KernelIsolationMode, KernelSandboxConfig, probe_kernel_capabilities};

/// Linux kernel isolation mode shared between `sumex-server` and `sumex-worker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KernelIsolationArg {
    Off,
    BestEffort,
    Strict,
}

/// Execution backend options accepted by `sumex-server --runner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunnerBackend {
    Local,
    Overlay,
    Firecracker,
    Cluster,
    Hybrid,
    K8sSandbox,
}

/// Local Tier-0 backend options accepted by `sumex-server --hybrid-local-backend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HybridLocalBackend {
    Overlay,
    Local,
}

/// Auto-merge execution mode options accepted by `sumex-server --auto-merge-mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoMergeModeArg {
    Disabled,
    GitFf,
    Github,
}

/// Provenance signing mode options accepted by `sumex-server --provenance-signing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProvenanceSigningArg {
    Disabled,
    CosignKeyless,
    CosignKey,
}

/// GitHub pull request merge method options accepted by `sumex-server --github-merge-method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GitHubMergeMethodArg {
    Squash,
    Merge,
    Rebase,
}

/// Execution backend options accepted by `sumex-worker --runner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkerRunnerBackend {
    Local,
    Overlay,
    Firecracker,
}

/// Resolves explicit CLI/config kernel isolation mode against the runner default.
pub fn resolve_kernel_sandbox_config(
    explicit_mode: Option<KernelIsolationArg>,
    default_mode: KernelIsolationMode,
    isolate_network: bool,
    cgroup_parent: Option<PathBuf>,
) -> KernelSandboxConfig {
    let mode = match explicit_mode {
        Some(KernelIsolationArg::Off) => KernelIsolationMode::Off,
        Some(KernelIsolationArg::BestEffort) => KernelIsolationMode::BestEffort,
        Some(KernelIsolationArg::Strict) => KernelIsolationMode::Strict,
        None => default_mode,
    };
    let mut cfg = match mode {
        KernelIsolationMode::Off => KernelSandboxConfig::off(),
        KernelIsolationMode::BestEffort => KernelSandboxConfig::best_effort(),
        KernelIsolationMode::Strict => KernelSandboxConfig::strict(),
    };
    cfg.isolate_network = isolate_network;
    cfg.cgroup_parent = cgroup_parent;
    cfg
}

/// Probes host Linux kernel sandbox capabilities when kernel isolation is enabled.
pub fn kernel_sandbox_startup_capabilities(
    cfg: &KernelSandboxConfig,
) -> Option<sumex_runner::KernelCapabilities> {
    cfg.is_enabled()
        .then(|| probe_kernel_capabilities(cfg.cgroup_parent.as_deref()))
}

/// Rejects empty or whitespace-only Bearer token values.
pub fn validate_auth_token_arg(auth_token: Option<&str>) -> Result<()> {
    if auth_token.is_some_and(|t| t.trim().is_empty()) {
        anyhow::bail!("--auth-token / SUMEX_AUTH_TOKEN must not be empty or whitespace");
    }
    Ok(())
}

/// Detects plaintext secret flags supplied on process argv (`--flag` or `--flag=value`).
pub fn detect_secret_flags_in_argv<'a>(argv: &[String], flags: &[&'a str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    for arg in argv {
        for flag in flags {
            let matches_exact = arg == flag;
            let matches_eq = arg
                .strip_prefix(flag)
                .is_some_and(|rest| rest.starts_with('='));
            if (matches_exact || matches_eq) && !found.contains(flag) {
                found.push(*flag);
            }
        }
    }
    found
}

/// Waits for `SIGINT` (Ctrl+C) or `SIGTERM` (on Unix).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM handler; waiting on Ctrl+C only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
