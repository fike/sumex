// SPDX-License-Identifier: Apache-2.0

//! Versioned declarative TOML configuration loader (`--config` / `SUMEX_CONFIG`) for
//! `sumex-server` and `sumex-worker`, enforcing `CLI > env > config > default` precedence
//! and rejecting plaintext secrets.

use crate::cli_common::{
    AutoMergeModeArg, GitHubMergeMethodArg, HybridLocalBackend, KernelIsolationArg,
    ProvenanceSigningArg, RunnerBackend, WorkerRunnerBackend,
};
use anyhow::{Context, Result};
use clap::ArgMatches;
use clap::parser::ValueSource;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Number, Value};
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use toml_edit::{Document, Item, Value as TomlValue};

/// Supported TOML schema version for `sumex-server` and `sumex-worker` config files.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted TOML configuration file size (`1 MiB`).
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Plaintext secret keys forbidden in `sumex-server` TOML config files.
pub const SERVER_FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "auth_token",
    "worker_auth_token",
    "kata_worker_auth_token",
    "compiler_cache_rw_token",
    "compiler_cache_ro_token",
    "eval_api_key",
    "github_token",
    "k8s_token",
];

/// Plaintext secret keys forbidden in `sumex-worker` TOML config files.
pub const WORKER_FORBIDDEN_SECRET_KEYS: &[&str] =
    &["auth_token", "worker_auth_token", "sccache_remote_token"];

/// Returns `true` when Clap received `id` explicitly from CLI arguments or environment variables.
pub fn is_explicit_arg(matches: &ArgMatches, id: &str) -> bool {
    matches!(
        matches.value_source(id),
        Some(ValueSource::CommandLine | ValueSource::EnvVariable)
    )
}

/// Applies `value` from TOML config to `target` only when `id` was not set via CLI or env.
pub fn apply_if_unset<T>(target: &mut T, value: Option<T>, matches: &ArgMatches, id: &str) {
    if !is_explicit_arg(matches, id)
        && let Some(v) = value
    {
        *target = v;
    }
}

/// Applies `Option<T>` `value` from TOML config to `target` only when `id` was not set via CLI or env.
pub fn apply_opt_if_unset<T>(
    target: &mut Option<T>,
    value: Option<T>,
    matches: &ArgMatches,
    id: &str,
) {
    if !is_explicit_arg(matches, id)
        && let Some(v) = value
    {
        *target = Some(v);
    }
}

/// Checks Unix permission bits on a configuration file and returns an actionable warning
/// when group or world bits (`0o077`) are set.
pub fn inspect_config_file_permissions(path: &Path, mode: u32) -> Option<String> {
    let perms = mode & 0o777;
    if (perms & 0o007) != 0 {
        return Some(format!(
            "config file '{}' is world-accessible (mode {perms:04o}); restrict permissions to 0600 (or 0440 for shared Kubernetes ConfigMap mounts)",
            path.display()
        ));
    }
    if (perms & 0o070) != 0 {
        return Some(format!(
            "config file '{}' is group-accessible (mode {perms:04o}); ensure only trusted service group members can read it (e.g. Kubernetes ConfigMap defaultMode 0440)",
            path.display()
        ));
    }
    None
}

fn toml_value_to_json(val: &TomlValue, key_path: &str) -> Result<Value> {
    match val {
        TomlValue::String(s) => Ok(Value::String(s.value().clone())),
        TomlValue::Integer(i) => Ok(Value::Number(Number::from(*i.value()))),
        TomlValue::Float(f) => {
            let num = *f.value();
            if !num.is_finite() {
                anyhow::bail!("config key '{key_path}' contains non-finite float value");
            }
            let json_num = Number::from_f64(num)
                .ok_or_else(|| anyhow::anyhow!("config key '{key_path}' has invalid float"))?;
            Ok(Value::Number(json_num))
        }
        TomlValue::Boolean(b) => Ok(Value::Bool(*b.value())),
        TomlValue::Datetime(_) => {
            anyhow::bail!("config key '{key_path}' uses unsupported TOML datetime type")
        }
        TomlValue::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let child_path = format!("{key_path}[{idx}]");
                out.push(toml_value_to_json(item, &child_path)?);
            }
            Ok(Value::Array(out))
        }
        TomlValue::InlineTable(tbl) => {
            let mut map = Map::with_capacity(tbl.len());
            for (k, v) in tbl.iter() {
                let child_path = if key_path.is_empty() {
                    k.to_string()
                } else {
                    format!("{key_path}.{k}")
                };
                map.insert(k.to_string(), toml_value_to_json(v, &child_path)?);
            }
            Ok(Value::Object(map))
        }
    }
}

fn toml_item_to_json(item: &Item, key_path: &str) -> Result<Value> {
    match item {
        Item::None => Ok(Value::Null),
        Item::Value(v) => toml_value_to_json(v, key_path),
        Item::Table(t) => {
            let mut map = Map::with_capacity(t.len());
            for (k, v) in t.iter() {
                let child_path = if key_path.is_empty() {
                    k.to_string()
                } else {
                    format!("{key_path}.{k}")
                };
                map.insert(k.to_string(), toml_item_to_json(v, &child_path)?);
            }
            Ok(Value::Object(map))
        }
        Item::ArrayOfTables(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, tbl) in arr.iter().enumerate() {
                let child_path = format!("{key_path}[{idx}]");
                let mut map = Map::with_capacity(tbl.len());
                for (k, v) in tbl.iter() {
                    map.insert(
                        k.to_string(),
                        toml_item_to_json(v, &format!("{child_path}.{k}"))?,
                    );
                }
                out.push(Value::Object(map));
            }
            Ok(Value::Array(out))
        }
    }
}

/// Parses and validates a versioned TOML configuration string, rejecting forbidden plaintext
/// secret keys, unsupported `version` values, and unknown fields.
pub fn parse_config_str<T: DeserializeOwned>(
    raw: &str,
    path_label: &str,
    forbidden_secret_keys: &[&str],
) -> Result<T> {
    let doc: Document<String> = raw
        .to_string()
        .parse()
        .map_err(|err| anyhow::anyhow!("failed parsing TOML config '{path_label}': {err}"))?;
    let root = doc.as_table();

    for key in forbidden_secret_keys {
        if root.contains_key(key) {
            anyhow::bail!(
                "config '{path_label}' must not contain plaintext secret key '{key}'; supply secrets via environment variables or secret file flags (e.g. secrets_file, k8s_token_file, github_app_private_key, grpc_tls_key, provenance_cosign_key)"
            );
        }
    }

    match root.get("version").and_then(Item::as_integer) {
        Some(v) if v == i64::from(CONFIG_SCHEMA_VERSION) => {}
        Some(other) => {
            anyhow::bail!(
                "config '{path_label}' has unsupported version {other}; expected version = {CONFIG_SCHEMA_VERSION}"
            );
        }
        None => {
            anyhow::bail!(
                "config '{path_label}' is missing required integer field 'version = {CONFIG_SCHEMA_VERSION}'"
            );
        }
    }

    let json_val = toml_item_to_json(doc.as_item(), "")?;
    serde_json::from_value(json_val)
        .with_context(|| format!("invalid configuration schema in '{path_label}'"))
}

/// Loads a TOML config file from disk (following symlinks for Kubernetes ConfigMap mounts),
/// enforcing regular-file and `1 MiB` caps and returning any Unix permission warning.
pub fn load_config_file<T: DeserializeOwned>(
    path: &Path,
    forbidden_secret_keys: &[&str],
) -> Result<(T, Option<String>)> {
    let meta = std::fs::metadata(path).with_context(|| {
        format!(
            "failed reading metadata for config file '{}'",
            path.display()
        )
    })?;
    if !meta.is_file() {
        anyhow::bail!(
            "config path '{}' must point to a regular file",
            path.display()
        );
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        anyhow::bail!(
            "config file '{}' ({} bytes) exceeds maximum size of {MAX_CONFIG_FILE_BYTES} bytes",
            path.display(),
            meta.len()
        );
    }

    let file = std::fs::File::open(path)
        .with_context(|| format!("failed opening config file '{}'", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed reading config file '{}'", path.display()))?;
    if (bytes.len() as u64) > MAX_CONFIG_FILE_BYTES {
        anyhow::bail!(
            "config file '{}' exceeds maximum size of {MAX_CONFIG_FILE_BYTES} bytes",
            path.display()
        );
    }
    let raw = String::from_utf8(bytes)
        .with_context(|| format!("config file '{}' must be valid UTF-8", path.display()))?;

    #[cfg(unix)]
    let permission_warning = {
        use std::os::unix::fs::PermissionsExt;
        inspect_config_file_permissions(path, meta.permissions().mode())
    };
    #[cfg(not(unix))]
    let permission_warning = None;

    let label = path.display().to_string();
    let parsed = parse_config_str(&raw, &label, forbidden_secret_keys)?;
    Ok((parsed, permission_warning))
}

macro_rules! define_config_struct {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $(
                $field:ident : $ty:ty => $kind:ident
            ),* $(,)?
        }
        pub const $ids_const:ident;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            /// Required schema version (must be `1`).
            pub version: u32,
            $(
                pub $field: Option<$ty>,
            )*
        }

        pub const $ids_const: &[&str] = &[
            $(stringify!($field),)*
        ];
    };
}

define_config_struct! {
    /// Declarative TOML schema (`version = 1`) for non-secret `sumex-server` settings.
    pub struct ServerConfigFile {
        grpc_addr: SocketAddr => val,
        http_addr: SocketAddr => val,
        data_dir: PathBuf => val,
        repo_root: PathBuf => opt,
        allowed_worker_hosts: Vec<String> => val,
        allow_unauthenticated: bool => val,
        max_concurrent_runs: usize => val,
        http_allowed_origins: Vec<String> => val,
        http_allowed_hosts: Vec<String> => val,
        secrets_file: PathBuf => opt,
        otlp_endpoint: String => opt,
        runner: RunnerBackend => val,
        kernel_isolation: KernelIsolationArg => opt,
        sandbox_isolate_network: bool => val,
        sandbox_cgroup_parent: PathBuf => opt,
        fc_bin: PathBuf => val,
        fc_kernel: PathBuf => val,
        fc_rootfs: PathBuf => val,
        fc_snapshot_dir: PathBuf => val,
        fc_slots: usize => val,
        fc_guest_uid: u32 => val,
        eval_endpoint: String => opt,
        eval_model: String => val,
        eval_allowed_models: Vec<String> => val,
        github_repos: Vec<String> => val,
        github_app_id: String => opt,
        github_app_private_key: PathBuf => opt,
        github_app_installation_id: u64 => opt,
        github_release_token_injection: bool => val,
        github_poll_secs: u64 => val,
        github_api_url: String => val,
        github_clone_url: String => val,
        github_dry_run: bool => val,
        github_per_step_checks: bool => val,
        github_recheck_comments: bool => val,
        github_speculative_queue: bool => val,
        github_details_base_url: String => opt,
        github_bot_actors: Vec<String> => val,
        require_tests_on_src_change: bool => val,
        policy_block_pipeline_edits_by_agent: bool => val,
        policy_detect_reward_hacking: bool => val,
        policy_block_secrets: bool => val,
        policy_sensitive_path_prefixes: Vec<String> => val,
        gc_interval_secs: u64 => val,
        gc_max_age_secs: u64 => val,
        gc_min_blob_age_secs: u64 => val,
        gc_runs_max_age_secs: u64 => val,
        compiler_cache_max_bytes: u64 => val,
        gc_max_bytes: u64 => val,
        audit_recover_truncated_tail: bool => val,
        scheduler_tick_secs: u64 => val,
        cluster_pool: String => val,
        cluster_no_worker_timeout_secs: u64 => val,
        cluster_queue_timeout_secs: u64 => val,
        control_plane_advertise_url: String => opt,
        k8s_api_url: String => opt,
        k8s_namespace: String => val,
        k8s_warm_pool: String => opt,
        k8s_release_warm_pool: String => opt,
        k8s_token_file: PathBuf => opt,
        k8s_ca_cert: PathBuf => opt,
        k8s_worker_port: u16 => val,
        k8s_claim_timeout_secs: u64 => val,
        k8s_max_concurrent_claims: usize => val,
        k8s_max_claims_per_run: usize => val,
        k8s_unreconciled_grace_secs: u64 => val,
        k8s_circuit_breaker_threshold: u32 => val,
        k8s_circuit_breaker_backoff_secs: u64 => val,
        k8s_run_scoped_leases: bool => val,
        concurrency_group_limits: Vec<String> => val,
        max_queued_steps: usize => val,
        step_queue_wait_timeout_secs: u64 => val,
        merge_queue_depth: usize => val,
        auto_merge_mode: AutoMergeModeArg => val,
        auto_merge_branch: String => val,
        github_merge_method: GitHubMergeMethodArg => val,
        local_slots: usize => val,
        local_vcpus: u32 => opt,
        hybrid_local_backend: HybridLocalBackend => val,
        hybrid_queue_for_autoscaler: bool => val,
        grpc_tls_cert: PathBuf => opt,
        grpc_tls_key: PathBuf => opt,
        grpc_ca_cert: PathBuf => opt,
        grpc_tls_domain: String => opt,
        provenance_signing: ProvenanceSigningArg => val,
        provenance_cosign_bin: PathBuf => val,
        provenance_cosign_key: PathBuf => opt,
        provenance_tsa_url: String => opt,
        provenance_rekor_url: String => opt,
        provenance_sign_fail_closed: bool => val,
    }
    pub const SERVER_CONFIG_FIELD_IDS;
}

define_config_struct! {
    /// Declarative TOML schema (`version = 1`) for non-secret `sumex-worker` settings.
    pub struct WorkerConfigFile {
        worker_id: String => opt,
        listen_addr: SocketAddr => val,
        advertise_endpoint: String => opt,
        control_plane_url: String => opt,
        allowed_control_plane_urls: Vec<String> => val,
        pool: String => val,
        max_slots: usize => val,
        capacity_vcpus: u32 => opt,
        capacity_memory_mb: u32 => opt,
        cargo_build_jobs: u32 => opt,
        data_dir: PathBuf => val,
        toolchains_dir: PathBuf => opt,
        no_toolchain_cache: bool => val,
        share_cargo_target: bool => val,
        cargo_target_seed_dir: PathBuf => opt,
        cargo_target_seed_mode: String => val,
        cargo_target_seed_max_copy_mb: u64 => val,
        sccache_dir: PathBuf => opt,
        sccache_bin: PathBuf => val,
        sccache_max_size: String => val,
        sccache_read_only: bool => val,
        sccache_remote_url: String => opt,
        sccache_remote_key_prefix: String => opt,
        sccache_persistent_daemon: bool => val,
        cargo_target_seed_publish_dir: PathBuf => opt,
        cargo_target_seed_publish_min_interval_secs: u64 => val,
        l1_cas_max_gb: u64 => val,
        max_cargo_target_gb: u64 => val,
        cargo_target_gc_interval_secs: u64 => val,
        cargo_target_idle_max_age_secs: u64 => val,
        heartbeat_secs: u64 => val,
        drain_timeout_secs: u64 => val,
        runner: WorkerRunnerBackend => val,
        kernel_isolation: KernelIsolationArg => opt,
        sandbox_isolate_network: bool => val,
        sandbox_cgroup_parent: PathBuf => opt,
        fc_bin: PathBuf => val,
        fc_kernel: PathBuf => val,
        fc_rootfs: PathBuf => val,
        fc_snapshot_dir: PathBuf => val,
        fc_slots: usize => val,
        fc_guest_uid: u32 => val,
        allow_unauthenticated: bool => val,
        grpc_tls_cert: PathBuf => opt,
        grpc_tls_key: PathBuf => opt,
        grpc_ca_cert: PathBuf => opt,
        grpc_tls_domain: String => opt,
    }
    pub const WORKER_CONFIG_FIELD_IDS;
}

/// Applies non-secret `ServerConfigFile` values to a target struct where Clap did not
/// receive an explicit CLI or environment value.
#[macro_export]
macro_rules! apply_server_config {
    ($args:expr, $cfg:expr, $matches:expr) => {{
        let args = $args;
        let cfg: $crate::config::ServerConfigFile = $cfg;
        let matches: &clap::ArgMatches = $matches;
        macro_rules! set_val {
            ($field:ident) => {
                $crate::config::apply_if_unset(
                    &mut args.$field,
                    cfg.$field,
                    matches,
                    stringify!($field),
                );
            };
        }
        macro_rules! set_opt {
            ($field:ident) => {
                $crate::config::apply_opt_if_unset(
                    &mut args.$field,
                    cfg.$field,
                    matches,
                    stringify!($field),
                );
            };
        }
        set_val!(grpc_addr);
        set_val!(http_addr);
        set_val!(data_dir);
        set_opt!(repo_root);
        set_val!(allowed_worker_hosts);
        set_val!(allow_unauthenticated);
        set_val!(max_concurrent_runs);
        set_val!(http_allowed_origins);
        set_val!(http_allowed_hosts);
        set_opt!(secrets_file);
        set_opt!(otlp_endpoint);
        set_val!(runner);
        set_opt!(kernel_isolation);
        set_val!(sandbox_isolate_network);
        set_opt!(sandbox_cgroup_parent);
        set_val!(fc_bin);
        set_val!(fc_kernel);
        set_val!(fc_rootfs);
        set_val!(fc_snapshot_dir);
        set_val!(fc_slots);
        set_val!(fc_guest_uid);
        set_opt!(eval_endpoint);
        set_val!(eval_model);
        set_val!(eval_allowed_models);
        set_val!(github_repos);
        set_opt!(github_app_id);
        set_opt!(github_app_private_key);
        set_opt!(github_app_installation_id);
        set_val!(github_release_token_injection);
        set_val!(github_poll_secs);
        set_val!(github_api_url);
        set_val!(github_clone_url);
        set_val!(github_dry_run);
        set_val!(github_per_step_checks);
        set_val!(github_recheck_comments);
        set_val!(github_speculative_queue);
        set_opt!(github_details_base_url);
        set_val!(github_bot_actors);
        set_val!(require_tests_on_src_change);
        set_val!(policy_block_pipeline_edits_by_agent);
        set_val!(policy_detect_reward_hacking);
        set_val!(policy_block_secrets);
        set_val!(policy_sensitive_path_prefixes);
        set_val!(gc_interval_secs);
        set_val!(gc_max_age_secs);
        set_val!(gc_min_blob_age_secs);
        set_val!(gc_runs_max_age_secs);
        set_val!(compiler_cache_max_bytes);
        set_val!(gc_max_bytes);
        set_val!(audit_recover_truncated_tail);
        set_val!(scheduler_tick_secs);
        set_val!(cluster_pool);
        set_val!(cluster_no_worker_timeout_secs);
        set_val!(cluster_queue_timeout_secs);
        set_opt!(control_plane_advertise_url);
        set_opt!(k8s_api_url);
        set_val!(k8s_namespace);
        set_opt!(k8s_warm_pool);
        set_opt!(k8s_release_warm_pool);
        set_opt!(k8s_token_file);
        set_opt!(k8s_ca_cert);
        set_val!(k8s_worker_port);
        set_val!(k8s_claim_timeout_secs);
        set_val!(k8s_max_concurrent_claims);
        set_val!(k8s_max_claims_per_run);
        set_val!(k8s_unreconciled_grace_secs);
        set_val!(k8s_circuit_breaker_threshold);
        set_val!(k8s_circuit_breaker_backoff_secs);
        set_val!(k8s_run_scoped_leases);
        set_val!(concurrency_group_limits);
        set_val!(max_queued_steps);
        set_val!(step_queue_wait_timeout_secs);
        set_val!(merge_queue_depth);
        set_val!(auto_merge_mode);
        set_val!(auto_merge_branch);
        set_val!(github_merge_method);
        set_val!(local_slots);
        set_opt!(local_vcpus);
        set_val!(hybrid_local_backend);
        set_val!(hybrid_queue_for_autoscaler);
        set_opt!(grpc_tls_cert);
        set_opt!(grpc_tls_key);
        set_opt!(grpc_ca_cert);
        set_opt!(grpc_tls_domain);
        set_val!(provenance_signing);
        set_val!(provenance_cosign_bin);
        set_opt!(provenance_cosign_key);
        set_opt!(provenance_tsa_url);
        set_opt!(provenance_rekor_url);
        set_val!(provenance_sign_fail_closed);
    }};
}

/// Applies non-secret `WorkerConfigFile` values to a target struct where Clap did not
/// receive an explicit CLI or environment value.
#[macro_export]
macro_rules! apply_worker_config {
    ($args:expr, $cfg:expr, $matches:expr) => {{
        let args = $args;
        let cfg: $crate::config::WorkerConfigFile = $cfg;
        let matches: &clap::ArgMatches = $matches;
        macro_rules! set_val {
            ($field:ident) => {
                $crate::config::apply_if_unset(
                    &mut args.$field,
                    cfg.$field,
                    matches,
                    stringify!($field),
                );
            };
        }
        macro_rules! set_opt {
            ($field:ident) => {
                $crate::config::apply_opt_if_unset(
                    &mut args.$field,
                    cfg.$field,
                    matches,
                    stringify!($field),
                );
            };
        }
        set_opt!(worker_id);
        set_val!(listen_addr);
        set_opt!(advertise_endpoint);
        set_opt!(control_plane_url);
        set_val!(allowed_control_plane_urls);
        set_val!(pool);
        set_val!(max_slots);
        set_opt!(capacity_vcpus);
        set_opt!(capacity_memory_mb);
        set_opt!(cargo_build_jobs);
        set_val!(data_dir);
        set_opt!(toolchains_dir);
        set_val!(no_toolchain_cache);
        set_val!(share_cargo_target);
        set_opt!(cargo_target_seed_dir);
        set_val!(cargo_target_seed_mode);
        set_val!(cargo_target_seed_max_copy_mb);
        set_opt!(sccache_dir);
        set_val!(sccache_bin);
        set_val!(sccache_max_size);
        set_val!(sccache_read_only);
        set_opt!(sccache_remote_url);
        set_opt!(sccache_remote_key_prefix);
        set_val!(sccache_persistent_daemon);
        set_opt!(cargo_target_seed_publish_dir);
        set_val!(cargo_target_seed_publish_min_interval_secs);
        set_val!(l1_cas_max_gb);
        set_val!(max_cargo_target_gb);
        set_val!(cargo_target_gc_interval_secs);
        set_val!(cargo_target_idle_max_age_secs);
        set_val!(heartbeat_secs);
        set_val!(drain_timeout_secs);
        set_val!(runner);
        set_opt!(kernel_isolation);
        set_val!(sandbox_isolate_network);
        set_opt!(sandbox_cgroup_parent);
        set_val!(fc_bin);
        set_val!(fc_kernel);
        set_val!(fc_rootfs);
        set_val!(fc_snapshot_dir);
        set_val!(fc_slots);
        set_val!(fc_guest_uid);
        set_val!(allow_unauthenticated);
        set_opt!(grpc_tls_cert);
        set_opt!(grpc_tls_key);
        set_opt!(grpc_ca_cert);
        set_opt!(grpc_tls_domain);
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_server_and_worker_configs_and_rejects_bad_schema_or_secrets() {
        let srv: ServerConfigFile = parse_config_str(
            r#"
version = 1
grpc_addr = "0.0.0.0:50051"
runner = "k8s-sandbox"
hybrid_local_backend = "overlay"
auto_merge_mode = "git-ff"
github_merge_method = "rebase"
provenance_signing = "cosign-keyless"
kernel_isolation = "strict"
policy_block_secrets = false
allowed_worker_hosts = ["10.0.0.0/8", "worker.internal"]
secrets_file = "/run/secrets/sumex.json"
k8s_token_file = "/var/run/secrets/kubernetes.io/serviceaccount/token"
"#,
            "server.toml",
            SERVER_FORBIDDEN_SECRET_KEYS,
        )
        .unwrap();
        assert_eq!(srv.version, 1);
        assert_eq!(srv.runner, Some(RunnerBackend::K8sSandbox));
        assert_eq!(srv.auto_merge_mode, Some(AutoMergeModeArg::GitFf));
        assert_eq!(srv.policy_block_secrets, Some(false));
        assert_eq!(srv.kernel_isolation, Some(KernelIsolationArg::Strict));
        assert_eq!(
            srv.allowed_worker_hosts,
            Some(vec!["10.0.0.0/8".into(), "worker.internal".into()])
        );

        let wrk: WorkerConfigFile = parse_config_str(
            r#"
version = 1
pool = "pool-a"
max_slots = 8
runner = "overlay"
cargo_target_seed_mode = "copy"
"#,
            "worker.toml",
            WORKER_FORBIDDEN_SECRET_KEYS,
        )
        .unwrap();
        assert_eq!(wrk.pool.as_deref(), Some("pool-a"));
        assert_eq!(wrk.max_slots, Some(8));
        assert_eq!(wrk.runner, Some(WorkerRunnerBackend::Overlay));

        // Missing or unsupported version fails closed.
        let missing_ver = parse_config_str::<ServerConfigFile>(
            "pool = \"x\"\n",
            "s.toml",
            SERVER_FORBIDDEN_SECRET_KEYS,
        )
        .unwrap_err();
        assert!(missing_ver.to_string().contains("version"));
        let bad_ver = parse_config_str::<ServerConfigFile>(
            "version = 2\n",
            "s.toml",
            SERVER_FORBIDDEN_SECRET_KEYS,
        )
        .unwrap_err();
        assert!(bad_ver.to_string().contains("unsupported version 2"));

        // Unknown field fails closed.
        let unknown = parse_config_str::<ServerConfigFile>(
            "version = 1\nno_such_flag = true\n",
            "s.toml",
            SERVER_FORBIDDEN_SECRET_KEYS,
        )
        .unwrap_err();
        assert!(format!("{unknown:#}").contains("no_such_flag"));

        // Datetime and non-finite float rejected cleanly.
        let dt_err = parse_config_str::<ServerConfigFile>(
            "version = 1\ncreated_at = 2026-01-01T00:00:00Z\n",
            "s.toml",
            SERVER_FORBIDDEN_SECRET_KEYS,
        )
        .unwrap_err();
        assert!(dt_err.to_string().contains("datetime"));
        let nan_err = parse_config_str::<ServerConfigFile>(
            "version = 1\nmax_concurrent_runs = nan\n",
            "s.toml",
            SERVER_FORBIDDEN_SECRET_KEYS,
        )
        .unwrap_err();
        assert!(nan_err.to_string().contains("non-finite"));

        // Every forbidden plaintext secret key is rejected with actionable guidance.
        let fake_tok = format!("tok_{}", "x".repeat(16));
        for key in SERVER_FORBIDDEN_SECRET_KEYS {
            let err = parse_config_str::<ServerConfigFile>(
                &format!("version = 1\n{key} = \"{fake_tok}\"\n"),
                "s.toml",
                SERVER_FORBIDDEN_SECRET_KEYS,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("plaintext secret key") && err.to_string().contains(key),
                "unexpected error for server secret '{key}': {err}"
            );
        }
        for key in WORKER_FORBIDDEN_SECRET_KEYS {
            let err = parse_config_str::<WorkerConfigFile>(
                &format!("version = 1\n{key} = \"{fake_tok}\"\n"),
                "w.toml",
                WORKER_FORBIDDEN_SECRET_KEYS,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("plaintext secret key") && err.to_string().contains(key),
                "unexpected error for worker secret '{key}': {err}"
            );
        }
    }

    #[test]
    fn loads_symlinked_config_enforces_caps_and_warns_on_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        std::fs::write(&real, "version = 1\nmax_concurrent_runs = 42\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.path().join("mounted.toml");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let (cfg, warn): (ServerConfigFile, Option<String>) =
                load_config_file(&link, SERVER_FORBIDDEN_SECRET_KEYS).unwrap();
            assert_eq!(cfg.max_concurrent_runs, Some(42));
            assert!(warn.is_none());

            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
            let (_, warn_world): (ServerConfigFile, Option<String>) =
                load_config_file(&link, SERVER_FORBIDDEN_SECRET_KEYS).unwrap();
            assert!(
                warn_world
                    .as_deref()
                    .is_some_and(|w| w.contains("world-accessible") && w.contains("0644"))
            );

            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o440)).unwrap();
            let (_, warn_group): (ServerConfigFile, Option<String>) =
                load_config_file(&link, SERVER_FORBIDDEN_SECRET_KEYS).unwrap();
            assert!(
                warn_group
                    .as_deref()
                    .is_some_and(|w| w.contains("group-accessible") && w.contains("0440"))
            );
        }

        // Directory and missing file fail closed.
        assert!(
            load_config_file::<ServerConfigFile>(dir.path(), SERVER_FORBIDDEN_SECRET_KEYS).is_err()
        );
        assert!(
            load_config_file::<ServerConfigFile>(
                &dir.path().join("missing.toml"),
                SERVER_FORBIDDEN_SECRET_KEYS
            )
            .is_err()
        );

        // Exact boundary (1 MiB) is accepted.
        assert_eq!(MAX_CONFIG_FILE_BYTES, 1_048_576);
        let exact = dir.path().join("exact.toml");
        let header = "version = 1\n";
        let mut exact_content = String::from(header);
        exact_content.push_str(&"#".repeat(MAX_CONFIG_FILE_BYTES as usize - header.len()));
        assert_eq!(exact_content.len() as u64, MAX_CONFIG_FILE_BYTES);
        std::fs::write(&exact, exact_content).unwrap();
        let (exact_cfg, _): (ServerConfigFile, Option<String>) =
            load_config_file(&exact, SERVER_FORBIDDEN_SECRET_KEYS).unwrap();
        assert_eq!(exact_cfg.version, CONFIG_SCHEMA_VERSION);

        // Oversized file (1 MiB + 1 byte) fails closed.
        let big = dir.path().join("big.toml");
        let mut content = String::from(header);
        content.push_str(&"#".repeat(MAX_CONFIG_FILE_BYTES as usize + 1 - header.len()));
        assert_eq!(content.len() as u64, MAX_CONFIG_FILE_BYTES + 1);
        std::fs::write(&big, content).unwrap();
        let err =
            load_config_file::<ServerConfigFile>(&big, SERVER_FORBIDDEN_SECRET_KEYS).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum size"));
    }

    #[test]
    fn precedence_helpers_respect_default_none_cli_and_env_sources() {
        let cmd = clap::Command::new("cfg-test")
            .arg(clap::Arg::new("port").long("port").default_value("8080"))
            .arg(clap::Arg::new("opt").long("opt"))
            .arg(
                clap::Arg::new("pkg")
                    .long("pkg")
                    .env("CARGO_PKG_NAME")
                    .default_value("fallback"),
            );

        // DefaultValue / None / EnvVariable (read-only CARGO_PKG_NAME; zero unsafe set_var).
        let m_defaults = cmd.clone().try_get_matches_from(["cfg-test"]).unwrap();
        assert_eq!(
            m_defaults.value_source("port"),
            Some(ValueSource::DefaultValue)
        );
        assert_eq!(m_defaults.value_source("opt"), None);
        assert_eq!(
            m_defaults.value_source("pkg"),
            Some(ValueSource::EnvVariable)
        );

        assert!(!is_explicit_arg(&m_defaults, "port"));
        assert!(!is_explicit_arg(&m_defaults, "opt"));
        assert!(is_explicit_arg(&m_defaults, "pkg"));

        let mut port_val = String::from("initial");
        apply_if_unset(&mut port_val, Some("from-cfg".into()), &m_defaults, "port");
        assert_eq!(port_val, "from-cfg");
        apply_if_unset(&mut port_val, None, &m_defaults, "port");
        assert_eq!(port_val, "from-cfg");

        let mut opt_val: Option<String> = None;
        apply_opt_if_unset(&mut opt_val, Some("from-cfg".into()), &m_defaults, "opt");
        assert_eq!(opt_val.as_deref(), Some("from-cfg"));
        apply_opt_if_unset(&mut opt_val, None, &m_defaults, "opt");
        assert_eq!(opt_val.as_deref(), Some("from-cfg"));

        let mut pkg_val = String::from("env-winner");
        apply_if_unset(&mut pkg_val, Some("from-cfg".into()), &m_defaults, "pkg");
        assert_eq!(pkg_val, "env-winner");

        let mut pkg_opt: Option<String> = Some("env-opt".into());
        apply_opt_if_unset(&mut pkg_opt, Some("from-cfg".into()), &m_defaults, "pkg");
        assert_eq!(pkg_opt.as_deref(), Some("env-opt"));

        // CommandLine overrides config for both apply_if_unset and apply_opt_if_unset.
        let m_cli = cmd
            .try_get_matches_from(["cfg-test", "--port", "9090", "--opt", "cli"])
            .unwrap();
        assert_eq!(m_cli.value_source("port"), Some(ValueSource::CommandLine));
        assert_eq!(m_cli.value_source("opt"), Some(ValueSource::CommandLine));
        assert!(is_explicit_arg(&m_cli, "port"));
        assert!(is_explicit_arg(&m_cli, "opt"));

        let mut cli_port = String::from("9090");
        apply_if_unset(&mut cli_port, Some("from-cfg".into()), &m_cli, "port");
        assert_eq!(cli_port, "9090");

        let mut cli_opt: Option<String> = None;
        apply_opt_if_unset(&mut cli_opt, Some("from-cfg".into()), &m_cli, "opt");
        assert!(cli_opt.is_none());
    }

    #[test]
    fn parses_checked_in_example_toml_configs() {
        let server_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/config/server.example.toml");
        let worker_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/config/worker.example.toml");

        let (server_cfg, _): (ServerConfigFile, Option<String>) =
            load_config_file(&server_path, SERVER_FORBIDDEN_SECRET_KEYS).unwrap();
        assert_eq!(server_cfg.version, CONFIG_SCHEMA_VERSION);
        assert_eq!(server_cfg.runner, Some(RunnerBackend::Hybrid));
        assert_eq!(server_cfg.audit_recover_truncated_tail, Some(false));
        assert_eq!(server_cfg.gc_max_bytes, Some(42_949_672_960));

        let (worker_cfg, _): (WorkerConfigFile, Option<String>) =
            load_config_file(&worker_path, WORKER_FORBIDDEN_SECRET_KEYS).unwrap();
        assert_eq!(worker_cfg.version, CONFIG_SCHEMA_VERSION);
        assert_eq!(worker_cfg.pool.as_deref(), Some("warm"));
        assert_eq!(worker_cfg.max_slots, Some(4));
        assert_eq!(worker_cfg.runner, Some(WorkerRunnerBackend::Local));
    }
}
