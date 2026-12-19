// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) const MAVEN_FILE_LOCK_FLAG: &str = "-Daether.syncContext.named.factory=file-lock";
/// Persistent per-worker toolchain cache directories managed alongside L1 CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainCacheLayout {
    pub root_dir: PathBuf,
    pub go_cache: PathBuf,
    pub go_mod_cache: PathBuf,
    pub cargo_target_dir: PathBuf,
    pub maven_repo_local: PathBuf,
    pub npm_cache: PathBuf,
    pub bun_cache: PathBuf,
    pub uv_cache: PathBuf,
    pub pip_cache: PathBuf,
    pub playwright_browsers: PathBuf,
}

impl ToolchainCacheLayout {
    /// Computes standard toolchain cache subdirectories under `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        let root_dir = root_dir.into();
        Self {
            go_cache: root_dir.join("go-build"),
            go_mod_cache: root_dir.join("go-mod"),
            cargo_target_dir: root_dir.join("cargo-target"),
            maven_repo_local: root_dir.join("m2-repository"),
            npm_cache: root_dir.join("npm-cache"),
            bun_cache: root_dir.join("bun-cache"),
            uv_cache: root_dir.join("uv-cache"),
            pip_cache: root_dir.join("pip-cache"),
            playwright_browsers: root_dir.join("playwright-browsers"),
            root_dir,
        }
    }

    /// Creates all persistent toolchain cache directories on disk.
    pub fn initialize(root_dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let layout = Self::new(root_dir);
        for dir in [
            &layout.go_cache,
            &layout.go_mod_cache,
            &layout.cargo_target_dir,
            &layout.maven_repo_local,
            &layout.npm_cache,
            &layout.bun_cache,
            &layout.uv_cache,
            &layout.pip_cache,
            &layout.playwright_browsers,
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(layout)
    }

    /// Builds environment overrides using the current process environment for pre-set keys.
    pub fn env_overrides(&self, share_cargo_target: bool) -> BTreeMap<String, String> {
        self.env_overrides_with(share_cargo_target, |k| std::env::var(k).ok())
    }

    /// Builds environment overrides with a custom environment lookup function.
    pub fn env_overrides_with(
        &self,
        share_cargo_target: bool,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for (key, default_path) in [
            ("GOCACHE", &self.go_cache),
            ("GOMODCACHE", &self.go_mod_cache),
            ("npm_config_cache", &self.npm_cache),
            ("BUN_INSTALL_CACHE_DIR", &self.bun_cache),
            ("UV_CACHE_DIR", &self.uv_cache),
            ("PIP_CACHE_DIR", &self.pip_cache),
            ("PLAYWRIGHT_BROWSERS_PATH", &self.playwright_browsers),
        ] {
            env.insert(
                key.to_string(),
                resolve_env_or_path(key, default_path, &lookup),
            );
        }
        env.insert(
            "MAVEN_OPTS".to_string(),
            merge_maven_opts(lookup("MAVEN_OPTS").as_deref(), &self.maven_repo_local),
        );
        if share_cargo_target {
            env.insert(
                "CARGO_TARGET_DIR".to_string(),
                resolve_env_or_path("CARGO_TARGET_DIR", &self.cargo_target_dir, &lookup),
            );
        }
        env
    }
}

pub(super) fn resolve_env_or_path(
    key: &str,
    default_path: &Path,
    lookup: &impl Fn(&str) -> Option<String>,
) -> String {
    lookup(key)
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default_path.to_string_lossy().into_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct QuotedFlag {
    pub(super) raw: String,
    pub(super) unquoted: String,
}

/// Splits whitespace-separated CLI flags while honoring `'...'`, `"..."`, and `\` escapes
/// so paths containing spaces are never split or corrupted.
pub(super) fn split_quoted_flags(input: &str) -> Vec<QuotedFlag> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&first) = chars.peek() {
        if first.is_whitespace() {
            chars.next();
            continue;
        }
        let mut raw = String::new();
        let mut unquoted = String::new();
        let mut in_single = false;
        let mut in_double = false;
        while let Some(&ch) = chars.peek() {
            if !in_single && !in_double && ch.is_whitespace() {
                break;
            }
            chars.next();
            raw.push(ch);
            if in_single {
                if ch == '\'' {
                    in_single = false;
                } else {
                    unquoted.push(ch);
                }
            } else if in_double {
                if ch == '"' {
                    in_double = false;
                } else if ch == '\\' {
                    if let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`' | '\n')
                    {
                        chars.next();
                        raw.push(next);
                        unquoted.push(next);
                    } else {
                        unquoted.push(ch);
                    }
                } else {
                    unquoted.push(ch);
                }
            } else if ch == '\'' {
                in_single = true;
            } else if ch == '"' {
                in_double = true;
            } else if ch == '\\' {
                if let Some(next) = chars.next() {
                    raw.push(next);
                    unquoted.push(next);
                }
            } else {
                unquoted.push(ch);
            }
        }
        if !raw.is_empty() {
            out.push(QuotedFlag { raw, unquoted });
        }
    }
    out
}

pub(super) fn format_maven_repo_flag(maven_repo_local: &Path) -> String {
    let raw_flag = format!("-Dmaven.repo.local={}", maven_repo_local.display());
    if raw_flag
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | '`'))
    {
        let mut escaped = String::with_capacity(raw_flag.len() + 4);
        escaped.push('"');
        for ch in raw_flag.chars() {
            if matches!(ch, '"' | '\\' | '$' | '`') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        escaped.push('"');
        escaped
    } else {
        raw_flag
    }
}

/// Ensures `-Dmaven.repo.local=<path>` and `-Daether.syncContext.named.factory=file-lock`
/// are present in `MAVEN_OPTS` without overwriting existing flags or corrupting spaced paths.
pub fn merge_maven_opts(existing: Option<&str>, maven_repo_local: &Path) -> String {
    let repo_flag = format_maven_repo_flag(maven_repo_local);
    let with_repo = merge_maven_flag(existing, &repo_flag);
    merge_maven_flag(Some(&with_repo), MAVEN_FILE_LOCK_FLAG)
}

pub(super) fn force_maven_flag(existing: Option<&str>, flag: &str) -> String {
    let parsed_flag = split_quoted_flags(flag);
    let target_unquoted = parsed_flag
        .first()
        .map(|f| f.unquoted.as_str())
        .unwrap_or(flag);
    let prop_prefix = target_unquoted
        .split_once('=')
        .map(|(k, _)| format!("{k}="));

    let mut kept: Vec<String> = Vec::new();
    if let Some(s) = existing.map(str::trim).filter(|s| !s.is_empty()) {
        for tok in split_quoted_flags(s) {
            let matches_target = match &prop_prefix {
                Some(prefix) => tok.unquoted.starts_with(prefix),
                None => tok.unquoted == target_unquoted,
            };
            if !matches_target {
                kept.push(tok.raw);
            }
        }
    }
    kept.push(flag.to_string());
    kept.join(" ")
}

pub(super) fn merge_maven_flag(existing: Option<&str>, flag: &str) -> String {
    let parsed_flag = split_quoted_flags(flag);
    let target_unquoted = parsed_flag
        .first()
        .map(|f| f.unquoted.as_str())
        .unwrap_or(flag);
    let prop_prefix = target_unquoted
        .split_once('=')
        .map(|(k, _)| format!("{k}="));

    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            let tokens = split_quoted_flags(s);
            let already_present = tokens.iter().any(|tok| match &prop_prefix {
                Some(prefix) => tok.unquoted.starts_with(prefix),
                None => tok.unquoted == target_unquoted,
            });
            if already_present {
                s.to_string()
            } else {
                format!("{s} {flag}")
            }
        }
        None => flag.to_string(),
    }
}
