// SPDX-License-Identifier: Apache-2.0

use super::cache_layout::{force_maven_flag, split_quoted_flags};
use std::collections::BTreeMap;
use sumex_core::StepSpec;

pub(super) const DENIED_ALLOWLIST_ENV_VARS: &[&str] = &[
    // Control Plane & cloud credentials / sockets
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "SUMEX_AUTH_TOKEN",
    "SUMEX_WORKER_AUTH_TOKEN",
    "SUMEX_KATA_WORKER_AUTH_TOKEN",
    "SUMEX_WORKER_SCCACHE_REMOTE_TOKEN",
    "SUMEX_CONFIG",
    "KUBECONFIG",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "SUMEX_EVAL_API_KEY",
    "SUMEX_K8S_TOKEN",
    "SUMEX_K8S_TOKEN_FILE",
    "SUMEX_SECRETS_FILE",
    "SUMEX_GITHUB_TOKEN",
    "SUMEX_GITHUB_APP_PRIVATE_KEY",
    "SUMEX_GITHUB_APP_ID",
    "SUMEX_GITHUB_APP_INSTALLATION_ID",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "GCP_SERVICE_ACCOUNT_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "PYPI_TOKEN",
    "TWINE_PASSWORD",
    "NUGET_API_KEY",
    "DOCKER_AUTH_CONFIG",
    "DOCKER_PASSWORD",
    "VAULT_TOKEN",
    "DATABASE_URL",
    "PGPASSWORD",
    "REDIS_PASSWORD",
    "GITLAB_TOKEN",
    "CI_JOB_TOKEN",
    "NEON_API_KEY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "SSH_AUTH_SOCK",
    // Dynamic linker, libc & shell startup injection
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "IFS",
    "CDPATH",
    "ZDOTDIR",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "HOSTALIASES",
    "LOCPATH",
    "NLSPATH",
    "RES_OPTIONS",
    // Language runtime / interpreter hijack
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "JVM_OPTS",
    // Rust / Cargo build-wrapper hijack
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    // Git command / exec injection
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "GIT_TEMPLATE_DIR",
    "GIT_PROXY_COMMAND",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_PAGER",
    "GIT_EXTERNAL_DIFF",
];

pub(super) const DENIED_ALLOWLIST_ENV_PREFIXES: &[&str] = &[
    "SUMEX_SECRET_",
    "SUMEX_GITHUB_",
    "SUMEX_K8S_",
    "SUMEX_EVAL_",
    "SUMEX_GRPC_",
    "SUMEX_COMPILER_CACHE_",
    "SUMEX_NEON_",
    "SUMEX_PROVENANCE_",
    "OTEL_EXPORTER_OTLP_",
    "GH_",
    "COSIGN_",
    "SIGSTORE_",
    "DYLD_",
    "LD_",
    "GIT_CONFIG_",
    "BASH_FUNC_",
    "CARGO_REGISTRIES_",
    "SCCACHE_",
    "ACTIONS_ID_TOKEN_",
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_",
    "KUBERNETES_",
];

/// Environment variable names permitted in `StepDispatchContext::ephemeral_release_env`.
/// Host values remain strictly blocked by `DENIED_ALLOWLIST_ENV_VARS` / `DENIED_ALLOWLIST_ENV_PREFIXES`.
pub const ALLOWED_EPHEMERAL_RELEASE_ENV_VARS: &[&str] = &["GH_TOKEN", "GH_REPO"];

/// Maximum UTF-8 byte length permitted for an ephemeral release environment variable value.
pub const MAX_EPHEMERAL_RELEASE_ENV_VALUE_BYTES: usize = 4096;

/// Returns `true` when `key` is explicitly allowlisted for authoritative ephemeral release injection.
pub fn is_allowed_ephemeral_release_env_var(key: &str) -> bool {
    ALLOWED_EPHEMERAL_RELEASE_ENV_VARS.contains(&key)
}

/// Validates a `(key, value)` pair before forwarding or injecting it via `ephemeral_release_env`.
pub fn validate_ephemeral_release_env_entry(key: &str, val: &str) -> bool {
    is_allowed_ephemeral_release_env_var(key)
        && !val.trim().is_empty()
        && !val.contains('\0')
        && !val.contains('\n')
        && !val.contains('\r')
        && val.len() <= MAX_EPHEMERAL_RELEASE_ENV_VALUE_BYTES
}

/// Returns `true` only when a step satisfies every isolation and policy precondition for receiving
/// short-lived ephemeral release credentials (`GH_TOKEN`, `GH_REPO`).
pub fn step_allows_ephemeral_release_env(step: &StepSpec, require_ephemeral_vm: bool) -> bool {
    !require_ephemeral_vm
        && step.stage == sumex_core::Stage::Release
        && step.isolation == sumex_core::IsolationTier::EphemeralVm
        && step.cache_policy == sumex_core::CachePolicy::Disabled
        && step.env_allowlist.iter().any(|k| k == "GH_TOKEN")
}

pub(super) const PROTECTED_RUNNER_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "TMPDIR",
    "SUMEX_DIFF_FILE",
    "SUMEX_MUTANT_CACHE_SEED",
    "SUMEX_MUTANT_CACHE_OUT",
    "CARGO_TARGET_DIR",
    "RUSTC_WRAPPER",
    "SCCACHE_DIR",
    "SCCACHE_LOCAL_RW_MODE",
    "SCCACHE_SERVER_UDS",
    "SCCACHE_CACHE_SIZE",
    "SCCACHE_IDLE_TIMEOUT",
    "SCCACHE_NO_DAEMON",
    "SCCACHE_WEBDAV_ENDPOINT",
    "SCCACHE_WEBDAV_TOKEN",
    "SCCACHE_WEBDAV_KEY_PREFIX",
    "SCCACHE_WEBDAV_RW_MODE",
    "SCCACHE_WEBDAV_DISABLE_CREATE_DIR",
    "GOCACHE",
    "GOMODCACHE",
    "NPM_CONFIG_CACHE",
    "BUN_INSTALL_CACHE_DIR",
    "UV_CACHE_DIR",
    "PIP_CACHE_DIR",
    "PLAYWRIGHT_BROWSERS_PATH",
];

/// Returns `true` if `key` is a sensitive Control Plane secret, credential, or dynamic-linker
/// variable that must never be exposed via `step.env_allowlist` or static `step.env`.
pub fn is_denied_allowlist_env_var(key: &str) -> bool {
    let normalized = key.trim().to_ascii_uppercase();
    if normalized.is_empty() || normalized.contains('=') || normalized.contains('\0') {
        return true;
    }
    if normalized.starts_with("CARGO_TARGET_")
        && (normalized.ends_with("_RUNNER")
            || normalized.ends_with("_LINKER")
            || normalized.ends_with("_RUSTFLAGS"))
    {
        return true;
    }
    DENIED_ALLOWLIST_ENV_VARS
        .iter()
        .any(|denied| normalized == *denied)
        || DENIED_ALLOWLIST_ENV_PREFIXES
            .iter()
            .any(|prefix| normalized.starts_with(prefix))
}

pub(crate) fn is_protected_runner_env_var(key: &str) -> bool {
    let normalized = key.trim().to_ascii_uppercase();
    PROTECTED_RUNNER_ENV_VARS
        .iter()
        .any(|protected| normalized == *protected)
}

pub(crate) fn is_denied_static_env_var(key: &str) -> bool {
    is_denied_allowlist_env_var(key) || key.chars().any(char::is_whitespace)
}

/// Resolved `(env_allowlist, static_env)` pairs ready for collision-free action-key hashing.
pub type ResolvedActionEnv = (Vec<(String, Option<String>)>, Vec<(String, String)>);

/// Resolves declared `step.env_allowlist` keys against the host environment and returns
/// `(allowlisted_env, static_env)` separately without key-prefix collisions.
pub fn resolve_action_env(step: &StepSpec) -> ResolvedActionEnv {
    let allowlisted: Vec<(String, Option<String>)> = step
        .env_allowlist
        .iter()
        .map(|key| {
            let val = (!is_denied_allowlist_env_var(key) && !is_protected_runner_env_var(key))
                .then(|| std::env::var(key).ok())
                .flatten();
            (key.clone(), val)
        })
        .collect();
    let static_env: Vec<(String, String)> = step
        .env
        .iter()
        .filter(|(key, val)| {
            !is_denied_static_env_var(key)
                && !is_protected_runner_env_var(key)
                && !val.contains('\0')
        })
        .map(|(key, val)| (key.clone(), val.clone()))
        .collect();
    (allowlisted, static_env)
}

/// Resolves declared `step.env_allowlist` keys against the host environment for action-key hashing,
/// plus deterministic sorted static `step.env` entries when present.
/// Denied variables resolve to `None` (allowlist) or are skipped (static) so secrets never leak into cache keys.
pub fn resolve_allowlisted_env(step: &StepSpec) -> Vec<(String, Option<String>)> {
    let (mut resolved, static_env) = resolve_action_env(step);
    for (key, val) in static_env {
        resolved.push((format!("static:{key}"), Some(val)));
    }
    resolved
}

fn is_protected_maven_flag(unquoted: &str) -> bool {
    unquoted.starts_with("-Dmaven.repo.local=")
        || unquoted.starts_with("-Daether.syncContext.named.factory=")
        || unquoted.starts_with("-Daether.syncContext.named.nameMapper=")
}

fn strip_protected_maven_flags(raw: &str) -> String {
    split_quoted_flags(raw)
        .into_iter()
        .filter(|tok| !is_protected_maven_flag(&tok.unquoted))
        .map(|tok| tok.raw)
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn insert_step_env_var(
    env: &mut BTreeMap<String, String>,
    key: &str,
    val: String,
    extra_env: &BTreeMap<String, String>,
) {
    if key.eq_ignore_ascii_case("MAVEN_OPTS") {
        let sanitized = strip_protected_maven_flags(&val);
        if let Some(extra_maven) = extra_env.get("MAVEN_OPTS") {
            let mut merged = sanitized;
            for tok in split_quoted_flags(extra_maven) {
                if is_protected_maven_flag(&tok.unquoted) {
                    let next =
                        force_maven_flag((!merged.is_empty()).then_some(merged.as_str()), &tok.raw);
                    merged = next;
                }
            }
            env.insert("MAVEN_OPTS".to_string(), merged);
        } else if !sanitized.is_empty() {
            env.insert("MAVEN_OPTS".to_string(), sanitized);
        }
    } else if !is_protected_runner_env_var(key)
        && !extra_env.keys().any(|k| k.eq_ignore_ascii_case(key))
    {
        env.insert(key.to_string(), val);
    }
}

pub(super) fn build_trusted_runner_env(
    extra_env: &BTreeMap<String, String>,
    lookup: impl Fn(&str) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in [
        "PATH",
        "HOME",
        "USER",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "TMPDIR",
    ] {
        if let Some(val) = lookup(key) {
            env.insert(key.to_string(), val);
        }
    }
    for (k, v) in extra_env {
        env.insert(k.clone(), v.clone());
    }
    env
}

pub(super) fn build_step_env(
    step: &StepSpec,
    extra_env: &BTreeMap<String, String>,
    lookup: impl Fn(&str) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut env = build_trusted_runner_env(extra_env, &lookup);
    for (key, val) in &step.env {
        if is_denied_static_env_var(key) || val.contains('\0') {
            continue;
        }
        insert_step_env_var(&mut env, key, val.clone(), extra_env);
    }
    for key in &step.env_allowlist {
        if is_denied_allowlist_env_var(key) {
            continue;
        }
        if let Some(val) = lookup(key) {
            insert_step_env_var(&mut env, key, val, extra_env);
        }
    }
    env
}
