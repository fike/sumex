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

/// Disables process dumpability (`PR_SET_DUMPABLE=0`) on Linux so same-UID child processes
/// cannot read `/proc/<ppid>/environ` or attach `ptrace` to the control plane or worker daemon.
pub fn harden_process_non_dumpable() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` takes only scalar integer arguments.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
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
        // SAFETY: read-only seccomp mode query.
        let seccomp_available =
            seccomp::parse_pr_get_seccomp_rc(unsafe { seccomp::syscall_pr_get_seccomp() });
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
    #[cfg(target_os = "linux")]
    cgroup: Option<cgroups::CgroupV2Guard>,
    #[cfg(target_os = "linux")]
    landlock: Option<landlock::PreparedLandlock>,
    #[cfg(target_os = "linux")]
    seccomp: Option<seccomp::PreparedSeccomp>,
    #[cfg(target_os = "linux")]
    namespaces: Option<namespaces::NamespacePlan>,
}

impl PreparedStepSandbox {
    pub(crate) fn disabled() -> Self {
        Self {
            report: KernelIsolationReport::default(),
            _step_tmp: None,
            #[cfg(target_os = "linux")]
            cgroup: None,
            #[cfg(target_os = "linux")]
            landlock: None,
            #[cfg(target_os = "linux")]
            seccomp: None,
            #[cfg(target_os = "linux")]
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
        let mut prepared = Self::prepare_with_tmp_path(
            config,
            workspace_root,
            step_tmp.as_ref().map(TempDir::path),
            step_env,
            resources,
            step_id,
        )?;
        prepared._step_tmp = step_tmp;
        Ok(prepared)
    }

    pub(crate) fn prepare_with_tmp_path(
        config: &KernelSandboxConfig,
        workspace_root: &Path,
        step_tmp_path: Option<&Path>,
        step_env: &BTreeMap<String, String>,
        resources: &ResourceLimits,
        step_id: &str,
    ) -> Result<Self, RunnerError> {
        if !config.is_enabled() {
            return Ok(Self::disabled());
        }

        #[cfg(target_os = "linux")]
        {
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
                        report.cgroups =
                            handle_layer_error(config.mode, "cgroups", step_id, reason)?;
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
                    step_tmp_path,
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
                        report.landlock =
                            handle_layer_error(config.mode, "landlock", step_id, reason)?;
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
                        report.seccomp =
                            handle_layer_error(config.mode, "seccomp", step_id, reason)?;
                        None
                    }
                }
            } else {
                None
            };

            Ok(Self {
                report,
                _step_tmp: None,
                cgroup,
                landlock,
                seccomp,
                namespaces,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (workspace_root, step_tmp_path, step_env, resources);
            let mut report = KernelIsolationReport::default();
            if config.enable_cgroups {
                report.cgroups = handle_layer_error(
                    config.mode,
                    "cgroups",
                    step_id,
                    "cgroups v2 unavailable on non-Linux host".into(),
                )?;
            }
            if config.enable_namespaces {
                report.namespaces = handle_layer_error(
                    config.mode,
                    "namespaces",
                    step_id,
                    "Linux namespaces unavailable on non-Linux host".into(),
                )?;
            }
            if config.enable_landlock {
                report.landlock = handle_layer_error(
                    config.mode,
                    "landlock",
                    step_id,
                    "Landlock unavailable on non-Linux host".into(),
                )?;
            }
            if config.enable_seccomp {
                report.seccomp = handle_layer_error(
                    config.mode,
                    "seccomp",
                    step_id,
                    "seccomp unavailable on non-Linux host".into(),
                )?;
            }
            Ok(Self {
                report,
                _step_tmp: None,
            })
        }
    }

    pub(crate) fn has_pre_exec_hooks(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.cgroup.is_some()
                || self.namespaces.is_some()
                || self.landlock.is_some()
                || self.seccomp.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    pub(crate) fn read_cgroup_stats(&self) -> Option<cgroups::CgroupV2Stats> {
        #[cfg(target_os = "linux")]
        {
            self.cgroup.as_ref().map(cgroups::CgroupV2Guard::read_stats)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    pub(crate) async fn cleanup(self: std::sync::Arc<Self>) -> bool {
        match std::sync::Arc::try_unwrap(self) {
            Ok(mut owned) => {
                #[cfg(target_os = "linux")]
                if let Some(cg) = owned.cgroup.take() {
                    cg.cleanup_async().await;
                }
                if let Some(tmp) = owned._step_tmp.take() {
                    let _ = tokio::task::spawn_blocking(move || drop(tmp)).await;
                }
                true
            }
            Err(shared) => {
                let _ = tokio::task::spawn_blocking(move || drop(shared)).await;
                false
            }
        }
    }

    /// Applies prepared isolation layers inside the child process after `fork()`.
    ///
    /// # Safety
    /// Must only be called in a freshly forked child process before `execve`. Performs only
    /// async-signal-safe syscalls on pre-opened fds and pre-formatted buffers without allocating
    /// or acquiring locks.
    #[cfg(target_os = "linux")]
    pub(crate) unsafe fn apply_in_pre_exec(&self) -> std::io::Result<()> {
        if let Some(ref cg) = self.cgroup {
            // SAFETY: caller guarantees post-fork pre-exec context; `cg` remains owned by parent.
            unsafe {
                cg.attach_self_pre_exec()?;
            }
        }
        if let Some(ref ns) = self.namespaces {
            // SAFETY: caller guarantees post-fork pre-exec context; `ns` buffers are immutable.
            unsafe {
                namespaces::apply_namespaces_pre_exec(ns)?;
            }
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
            // SAFETY: `PR_SET_NO_NEW_PRIVS` was just set above; `ll` stays owned by parent.
            unsafe {
                ll.restrict_self_pre_exec()?;
            }
        }
        if let Some(ref sc) = self.seccomp {
            // SAFETY: `PR_SET_NO_NEW_PRIVS` was just set above; `sc` filter stays owned by parent.
            unsafe {
                sc.install_pre_exec()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single_layer_config(layer: &str) -> KernelSandboxConfig {
        let mut cfg = KernelSandboxConfig {
            mode: KernelIsolationMode::BestEffort,
            ..KernelSandboxConfig::off()
        };
        match layer {
            "cgroups" => cfg.enable_cgroups = true,
            "landlock" => cfg.enable_landlock = true,
            "seccomp" => cfg.enable_seccomp = true,
            "namespaces" => cfg.enable_namespaces = true,
            _ => panic!("unknown layer {layer}"),
        }
        cfg
    }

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
    fn sandbox_config_constructors_and_report_flags_cover_every_layer() {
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

        for layer in ["cgroups", "landlock", "seccomp", "namespaces"] {
            assert!(
                single_layer_config(layer).is_enabled(),
                "single layer '{layer}' must count as enabled"
            );
        }

        let strict = KernelSandboxConfig::strict();
        assert!(strict.is_enabled());
        assert_eq!(strict.mode, KernelIsolationMode::Strict);

        let mut empty_strict = KernelSandboxConfig::strict();
        empty_strict.enable_cgroups = false;
        empty_strict.enable_landlock = false;
        empty_strict.enable_seccomp = false;
        empty_strict.enable_namespaces = false;
        assert!(!empty_strict.is_enabled());

        let base = KernelIsolationReport::default();
        assert!(!base.has_degraded());
        assert!(!base.cgroups.is_enforced());

        for field in ["cgroups", "landlock", "seccomp", "namespaces"] {
            let mut rep = KernelIsolationReport::default();
            match field {
                "cgroups" => rep.cgroups = LayerStatus::Degraded("d".into()),
                "landlock" => rep.landlock = LayerStatus::Degraded("d".into()),
                "seccomp" => rep.seccomp = LayerStatus::Degraded("d".into()),
                "namespaces" => rep.namespaces = LayerStatus::Degraded("d".into()),
                _ => unreachable!(),
            }
            assert!(
                rep.has_degraded(),
                "degraded '{field}' must set has_degraded"
            );
        }

        let enforced = KernelIsolationReport {
            landlock: LayerStatus::Enforced("abi-v3".into()),
            ..KernelIsolationReport::default()
        };
        assert!(enforced.landlock.is_enforced());
        assert!(!enforced.has_degraded());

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

    #[cfg(target_os = "linux")]
    #[test]
    fn has_pre_exec_hooks_detects_each_individual_linux_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let procs_file = tmp.path().join("cgroup.procs");
        std::fs::write(&procs_file, "").unwrap();
        let cg_guard =
            cgroups::CgroupV2Guard::from_test_file(tmp.path().to_path_buf(), &procs_file);
        let cg_only = PreparedStepSandbox {
            cgroup: Some(cg_guard),
            ..PreparedStepSandbox::disabled()
        };
        assert!(cg_only.has_pre_exec_hooks());

        let ns_only = PreparedStepSandbox {
            namespaces: Some(namespaces::build_namespace_plan(
                namespaces::NamespacePrivilege::Root,
                0,
                0,
                false,
            )),
            ..PreparedStepSandbox::disabled()
        };
        assert!(ns_only.has_pre_exec_hooks());

        let ll_paths =
            landlock::build_landlock_policy_paths(tmp.path(), None, &BTreeMap::new(), &[], &[]);
        let ll_only = PreparedStepSandbox {
            landlock: Some(landlock::PreparedLandlock::build(&ll_paths).unwrap()),
            ..PreparedStepSandbox::disabled()
        };
        assert!(ll_only.has_pre_exec_hooks());

        let sc_only = PreparedStepSandbox {
            seccomp: Some(seccomp::PreparedSeccomp::build().unwrap()),
            ..PreparedStepSandbox::disabled()
        };
        assert!(sc_only.has_pre_exec_hooks());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn harden_process_non_dumpable_sets_dumpable_zero_in_child() {
        // SAFETY: forked child performs only async-signal-safe `prctl` calls and `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: scalar `prctl` calls only; immediate `_exit`.
            unsafe {
                if harden_process_non_dumpable().is_err() {
                    libc::_exit(1);
                }
                let dumpable = libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0);
                libc::_exit(if dumpable == 0 { 0 } else { 2 });
            }
        }
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: `pid` is our forked child and `status` is valid writable memory.
            let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            if rc < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            assert_eq!(rc, pid);
            break;
        }
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prepared_step_sandbox_cleanup_handles_shared_and_unique_arcs() {
        let shared_tmp = tempfile::tempdir().unwrap();
        let shared_path = shared_tmp.path().to_path_buf();
        let shared = std::sync::Arc::new(PreparedStepSandbox {
            _step_tmp: Some(shared_tmp),
            ..PreparedStepSandbox::disabled()
        });
        let clone = std::sync::Arc::clone(&shared);
        assert!(
            !shared.cleanup().await,
            "cleanup on shared Arc must return false"
        );
        assert!(
            shared_path.exists(),
            "shared Arc tempdir must stay alive while clone exists"
        );
        assert!(clone.cleanup().await);
        assert!(!shared_path.exists());

        let step_tmp = tempfile::tempdir().unwrap();
        let step_tmp_path = step_tmp.path().to_path_buf();
        #[cfg(target_os = "linux")]
        let (cg_root, cg_dir, unblocker) = {
            let root = tempfile::tempdir().unwrap();
            let procs_file = root.path().join("cgroup.procs");
            std::fs::write(&procs_file, "").unwrap();
            let dir = root.path().join("sb-cg");
            std::fs::create_dir_all(&dir).unwrap();
            let blocker = dir.join("blocker");
            std::fs::write(&blocker, "x").unwrap();
            let cg =
                cgroups::CgroupV2Guard::from_test_file_with_cleanup(dir.clone(), &procs_file, true);
            let bg = tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                std::fs::remove_file(blocker).unwrap();
            });
            ((root, cg), dir, bg)
        };
        let unique = std::sync::Arc::new(PreparedStepSandbox {
            _step_tmp: Some(step_tmp),
            #[cfg(target_os = "linux")]
            cgroup: Some(cg_root.1),
            ..PreparedStepSandbox::disabled()
        });
        assert_eq!(PreparedStepSandbox::disabled().read_cgroup_stats(), None);
        #[cfg(target_os = "linux")]
        {
            let mem_events = cg_dir.join("memory.events");
            std::fs::write(&mem_events, "oom_kill 3\n").unwrap();
            assert_eq!(
                unique.read_cgroup_stats(),
                Some(cgroups::CgroupV2Stats {
                    oom_kill: 3,
                    ..cgroups::CgroupV2Stats::default()
                })
            );
            std::fs::remove_file(&mem_events).unwrap();
        }
        assert!(unique.cleanup().await);
        assert!(!step_tmp_path.exists());
        #[cfg(target_os = "linux")]
        {
            unblocker.await.unwrap();
            assert!(!cg_dir.exists());
        }
    }
}
