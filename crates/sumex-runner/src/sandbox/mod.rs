// SPDX-License-Identifier: Apache-2.0

//! Linux kernel sandboxing layers (cgroups v2, Landlock, baseline seccomp-bpf, and namespaces)
//! with explicit `Off` / `BestEffort` / `Strict` degradation modes.

pub mod cgroups;
pub mod landlock;
pub mod namespaces;
pub mod seccomp;

use crate::RunnerError;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use sumex_core::ResourceLimits;
use tempfile::TempDir;
use tracing::warn;

/// Controls how Linux kernel isolation layers handle unavailable host features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KernelIsolationMode {
    /// Disable all kernel sandbox layers (default for `local` runner).
    #[default]
    Off,
    /// Enforce every supported layer and warn + record degraded status for unavailable layers
    /// (default for `overlay` runner).
    BestEffort,
    /// Fail closed with `RunnerError::Sandbox` if any enabled layer cannot be enforced.
    Strict,
}

impl KernelIsolationMode {
    /// Parses a CLI/env mode name (`off`, `best-effort`/`best_effort`, `strict`).
    pub fn parse_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Some(Self::Off),
            "best-effort" | "best_effort" => Some(Self::BestEffort),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }

    /// Returns the canonical kebab-case identifier used in CLI flags and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::BestEffort => "best-effort",
            Self::Strict => "strict",
        }
    }
}

/// Configuration selecting which Linux kernel isolation layers are applied to a step process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelSandboxConfig {
    pub mode: KernelIsolationMode,
    pub enable_cgroups: bool,
    pub enable_landlock: bool,
    pub enable_seccomp: bool,
    pub enable_namespaces: bool,
    pub isolate_network: bool,
    pub cgroup_parent: Option<PathBuf>,
    pub extra_ro_paths: Vec<PathBuf>,
    pub extra_rw_paths: Vec<PathBuf>,
}

impl Default for KernelSandboxConfig {
    fn default() -> Self {
        Self::off()
    }
}

impl KernelSandboxConfig {
    /// Disables all kernel sandbox layers.
    pub fn off() -> Self {
        Self {
            mode: KernelIsolationMode::Off,
            enable_cgroups: false,
            enable_landlock: false,
            enable_seccomp: false,
            enable_namespaces: false,
            isolate_network: false,
            cgroup_parent: None,
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
        }
    }

    /// Enables all four kernel isolation layers in `BestEffort` mode.
    pub fn best_effort() -> Self {
        Self {
            mode: KernelIsolationMode::BestEffort,
            enable_cgroups: true,
            enable_landlock: true,
            enable_seccomp: true,
            enable_namespaces: true,
            isolate_network: false,
            cgroup_parent: None,
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
        }
    }

    /// Enables all four kernel isolation layers in fail-closed `Strict` mode.
    pub fn strict() -> Self {
        Self {
            mode: KernelIsolationMode::Strict,
            ..Self::best_effort()
        }
    }

    /// Returns `true` when sandbox mode is active and at least one layer is enabled.
    pub fn is_enabled(&self) -> bool {
        self.mode != KernelIsolationMode::Off
            && (self.enable_cgroups
                || self.enable_landlock
                || self.enable_seccomp
                || self.enable_namespaces)
    }
}

/// Per-layer enforcement outcome reported for a single step execution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LayerStatus {
    #[default]
    Disabled,
    Enforced(String),
    Degraded(String),
}

impl LayerStatus {
    /// Returns `true` when this layer is actively enforced.
    pub fn is_enforced(&self) -> bool {
        matches!(self, Self::Enforced(_))
    }

    /// Returns `true` when this layer was requested but degraded on the host.
    pub fn is_degraded(&self) -> bool {
        matches!(self, Self::Degraded(_))
    }
}

/// Summary of which kernel isolation layers were enforced, degraded, or disabled for a step.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KernelIsolationReport {
    pub cgroups: LayerStatus,
    pub landlock: LayerStatus,
    pub seccomp: LayerStatus,
    pub namespaces: LayerStatus,
}

impl KernelIsolationReport {
    /// Returns `true` if any layer degraded during step preparation.
    pub fn has_degraded(&self) -> bool {
        self.cgroups.is_degraded()
            || self.landlock.is_degraded()
            || self.seccomp.is_degraded()
            || self.namespaces.is_degraded()
    }
}

/// Host kernel capabilities detected by a read-only startup probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCapabilities {
    pub platform: &'static str,
    pub cgroup_v2_dir: Option<PathBuf>,
    pub cgroup_controllers: Vec<String>,
    pub landlock_abi: Option<u32>,
    pub seccomp_available: bool,
    pub userns_available: bool,
    pub userns_reason: Option<String>,
}

/// Probes host Linux kernel isolation capabilities without mutating step state.
pub fn probe_kernel_capabilities(cgroup_parent: Option<&Path>) -> KernelCapabilities {
    #[cfg(target_os = "linux")]
    {
        let (cgroup_v2_dir, cgroup_controllers) =
            match cgroups::discover_delegated_cgroup_parent(cgroup_parent) {
                Ok((dir, ctrls)) => (Some(dir), ctrls),
                Err(_) => (None, Vec::new()),
            };
        let landlock_abi = landlock::probe_landlock_abi();
        let seccomp_available = seccomp::probe_seccomp_available();
        let (userns_available, userns_reason) = match namespaces::probe_namespace_privilege() {
            Ok(_) => (true, None),
            Err(reason) => (false, Some(reason)),
        };
        KernelCapabilities {
            platform: "linux",
            cgroup_v2_dir,
            cgroup_controllers,
            landlock_abi,
            seccomp_available,
            userns_available,
            userns_reason,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cgroup_parent;
        KernelCapabilities {
            platform: std::env::consts::OS,
            cgroup_v2_dir: None,
            cgroup_controllers: Vec::new(),
            landlock_abi: None,
            seccomp_available: false,
            userns_available: false,
            userns_reason: Some("Linux namespaces are unavailable on non-Linux hosts".into()),
        }
    }
}

fn handle_layer_error(
    mode: KernelIsolationMode,
    layer: &'static str,
    step_id: &str,
    reason: String,
) -> Result<LayerStatus, RunnerError> {
    if mode == KernelIsolationMode::Strict {
        return Err(RunnerError::Sandbox(format!(
            "strict kernel isolation failed on layer '{layer}' for step '{step_id}': {reason}"
        )));
    }
    warn!(
        layer,
        step = step_id,
        reason = %reason,
        "kernel isolation layer degraded in best-effort mode"
    );
    Ok(LayerStatus::Degraded(reason))
}

/// Prepared per-step kernel sandbox state; all allocations, opens, and probes finish before `fork()`.
pub(crate) struct PreparedStepSandbox {
    pub(crate) report: KernelIsolationReport,
    _step_tmp: Option<TempDir>,
    cgroup: Option<cgroups::CgroupV2Guard>,
    landlock: Option<landlock::PreparedLandlock>,
    seccomp: Option<seccomp::PreparedSeccomp>,
    namespaces: Option<namespaces::NamespacePlan>,
}

impl PreparedStepSandbox {
    pub(crate) fn disabled() -> Self {
        Self {
            report: KernelIsolationReport::default(),
            _step_tmp: None,
            cgroup: None,
            landlock: None,
            seccomp: None,
            namespaces: None,
        }
    }

    pub(crate) fn prepare(
        config: &KernelSandboxConfig,
        workspace_root: &Path,
        step_tmp: Option<TempDir>,
        step_env: &BTreeMap<String, String>,
        resources: &ResourceLimits,
        step_id: &str,
    ) -> Result<Self, RunnerError> {
        if !config.is_enabled() {
            return Ok(Self::disabled());
        }

        let mut report = KernelIsolationReport::default();

        let cgroup = if config.enable_cgroups {
            match cgroups::discover_delegated_cgroup_parent(config.cgroup_parent.as_deref())
                .and_then(|(parent, controllers)| {
                    cgroups::CgroupV2Guard::create(&parent, &controllers, step_id, resources)
                }) {
                Ok(guard) => {
                    report.cgroups = LayerStatus::Enforced(guard.summary().to_string());
                    Some(guard)
                }
                Err(reason) => {
                    report.cgroups = handle_layer_error(config.mode, "cgroups", step_id, reason)?;
                    None
                }
            }
        } else {
            None
        };

        let namespaces = if config.enable_namespaces {
            match namespaces::prepare_namespace_plan(config.isolate_network) {
                Ok(plan) => {
                    report.namespaces = LayerStatus::Enforced(plan.summary().to_string());
                    Some(plan)
                }
                Err(reason) => {
                    report.namespaces =
                        handle_layer_error(config.mode, "namespaces", step_id, reason)?;
                    None
                }
            }
        } else {
            None
        };

        let landlock = if config.enable_landlock {
            let paths = landlock::build_landlock_policy_paths(
                workspace_root,
                step_tmp.as_ref().map(TempDir::path),
                step_env,
                &config.extra_ro_paths,
                &config.extra_rw_paths,
            );
            match landlock::PreparedLandlock::build(&paths) {
                Ok(prepared) => {
                    report.landlock = LayerStatus::Enforced(format!("abi-v{}", prepared.abi()));
                    Some(prepared)
                }
                Err(reason) => {
                    report.landlock = handle_layer_error(config.mode, "landlock", step_id, reason)?;
                    None
                }
            }
        } else {
            None
        };

        let seccomp = if config.enable_seccomp {
            match seccomp::PreparedSeccomp::build() {
                Ok(prepared) => {
                    report.seccomp = LayerStatus::Enforced(prepared.summary().to_string());
                    Some(prepared)
                }
                Err(reason) => {
                    report.seccomp = handle_layer_error(config.mode, "seccomp", step_id, reason)?;
                    None
                }
            }
        } else {
            None
        };

        Ok(Self {
            report,
            _step_tmp: step_tmp,
            cgroup,
            landlock,
            seccomp,
            namespaces,
        })
    }

    pub(crate) fn has_pre_exec_hooks(&self) -> bool {
        self.cgroup.is_some()
            || self.namespaces.is_some()
            || self.landlock.is_some()
            || self.seccomp.is_some()
    }

    /// Applies prepared isolation layers inside the child process after `fork()`.
    ///
    /// # Safety / Signal-Safety
    /// Must only call async-signal-safe syscalls on pre-opened fds and pre-formatted buffers.
    /// Zero heap allocations, zero locks, and zero logging are permitted here.
    #[cfg(target_os = "linux")]
    pub(crate) fn apply_in_pre_exec(&self) -> std::io::Result<()> {
        if let Some(ref cg) = self.cgroup {
            cg.attach_self_pre_exec()?;
        }
        if let Some(ref ns) = self.namespaces {
            namespaces::apply_namespaces_pre_exec(ns)?;
        }
        if self.landlock.is_some() || self.seccomp.is_some() {
            // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` takes only scalar integer args
            // and is required before unprivileged Landlock and seccomp-bpf filters.
            let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if let Some(ref ll) = self.landlock {
            ll.restrict_self_pre_exec()?;
        }
        if let Some(ref sc) = self.seccomp {
            sc.install_pre_exec()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_isolation_mode_parses_and_formats_canonically() {
        assert_eq!(
            KernelIsolationMode::parse_opt("off"),
            Some(KernelIsolationMode::Off)
        );
        assert_eq!(
            KernelIsolationMode::parse_opt("NONE"),
            Some(KernelIsolationMode::Off)
        );
        assert_eq!(
            KernelIsolationMode::parse_opt("disabled"),
            Some(KernelIsolationMode::Off)
        );
        assert_eq!(
            KernelIsolationMode::parse_opt("best-effort"),
            Some(KernelIsolationMode::BestEffort)
        );
        assert_eq!(
            KernelIsolationMode::parse_opt(" best_effort "),
            Some(KernelIsolationMode::BestEffort)
        );
        assert_eq!(
            KernelIsolationMode::parse_opt("strict"),
            Some(KernelIsolationMode::Strict)
        );
        assert_eq!(KernelIsolationMode::parse_opt("unknown"), None);

        assert_eq!(KernelIsolationMode::Off.as_str(), "off");
        assert_eq!(KernelIsolationMode::BestEffort.as_str(), "best-effort");
        assert_eq!(KernelIsolationMode::Strict.as_str(), "strict");
    }

    #[test]
    fn sandbox_config_constructors_and_report_flags_behave_precisely() {
        let off = KernelSandboxConfig::off();
        assert!(!off.is_enabled());
        assert_eq!(off.mode, KernelIsolationMode::Off);

        let be = KernelSandboxConfig::best_effort();
        assert!(be.is_enabled());
        assert_eq!(be.mode, KernelIsolationMode::BestEffort);
        assert!(
            be.enable_cgroups && be.enable_landlock && be.enable_seccomp && be.enable_namespaces
        );
        assert!(!be.isolate_network);

        let strict = KernelSandboxConfig::strict();
        assert!(strict.is_enabled());
        assert_eq!(strict.mode, KernelIsolationMode::Strict);

        let mut empty_strict = KernelSandboxConfig::strict();
        empty_strict.enable_cgroups = false;
        empty_strict.enable_landlock = false;
        empty_strict.enable_seccomp = false;
        empty_strict.enable_namespaces = false;
        assert!(!empty_strict.is_enabled());

        let mut report = KernelIsolationReport::default();
        assert!(!report.has_degraded());
        assert!(!report.cgroups.is_enforced());
        report.landlock = LayerStatus::Enforced("abi-v3".into());
        assert!(report.landlock.is_enforced());
        assert!(!report.has_degraded());
        report.namespaces = LayerStatus::Degraded("apparmor".into());
        assert!(report.namespaces.is_degraded());
        assert!(report.has_degraded());

        let err = handle_layer_error(
            KernelIsolationMode::Strict,
            "landlock",
            "build",
            "unsupported".into(),
        )
        .unwrap_err();
        assert!(matches!(err, RunnerError::Sandbox(_)));
        assert!(err.to_string().contains("landlock"));

        let degraded = handle_layer_error(
            KernelIsolationMode::BestEffort,
            "namespaces",
            "build",
            "blocked".into(),
        )
        .unwrap();
        assert_eq!(degraded, LayerStatus::Degraded("blocked".into()));
    }

    #[test]
    fn disabled_prepare_skips_all_hooks_and_probe_is_read_only() {
        let ws = tempfile::tempdir().unwrap();
        let prepared = PreparedStepSandbox::prepare(
            &KernelSandboxConfig::off(),
            ws.path(),
            None,
            &BTreeMap::new(),
            &ResourceLimits::default(),
            "unit",
        )
        .unwrap();
        assert!(!prepared.has_pre_exec_hooks());
        assert_eq!(prepared.report, KernelIsolationReport::default());

        let caps = probe_kernel_capabilities(None);
        assert!(!caps.platform.is_empty());
        #[cfg(target_os = "linux")]
        assert_eq!(caps.platform, "linux");
    }
}
