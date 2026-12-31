// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) const MAVEN_FILE_LOCK_FLAG: &str = "-Daether.syncContext.named.factory=file-lock";
pub(super) const MAVEN_FILE_LOCK_NAME_MAPPER_FLAG: &str =
    "-Daether.syncContext.named.nameMapper=file-gav";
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
        env.extend(detect_offline_cargo_env(&self.root_dir, &lookup));
        env
    }
}

const MAX_INHERITED_GIT_CONFIG_ENTRIES: usize = 64;
pub(crate) const CARGO_DENY_DEFAULT_ADVISORY_DB_DIR: &str = "advisory-db-3157b0e258782691";

fn copy_dir_writable(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let dest_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_writable(&entry.path(), &dest_path)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &dest_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = std::fs::metadata(&dest_path)?.permissions();
                perms.set_mode(perms.mode() | 0o200);
                std::fs::set_permissions(&dest_path, perms)?;
            }
        }
    }
    Ok(())
}

const ALLOWED_CARGO_HOME_ENTRIES: &[&str] = &[
    "bin",
    "config",
    "config.toml",
    "registry",
    "git",
    "advisory-db",
];

fn ensure_offline_cargo_deny_advisory_db(cargo_home: &Path, advisory_db: &Path) -> Option<PathBuf> {
    let advisory_dbs = cargo_home.join("advisory-dbs");
    std::fs::create_dir_all(&advisory_dbs).ok()?;
    let deny_dir = advisory_dbs.join(CARGO_DENY_DEFAULT_ADVISORY_DB_DIR);
    if deny_dir
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        std::fs::remove_file(&deny_dir).ok()?;
    }
    if !deny_dir.is_dir() {
        let tmp_dir = tempfile::Builder::new()
            .prefix(&format!(".{CARGO_DENY_DEFAULT_ADVISORY_DB_DIR}.tmp-"))
            .tempdir_in(&advisory_dbs)
            .ok()?;
        let staging = tmp_dir.path().join("db");
        if copy_dir_writable(advisory_db, &staging).is_err() {
            crate::remove_tempdir_writable(tmp_dir);
            return None;
        }
        if let Err(err) = std::fs::rename(&staging, &deny_dir)
            && !matches!(
                err.kind(),
                std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty
            )
            && !deny_dir.is_dir()
        {
            crate::remove_tempdir_writable(tmp_dir);
            return None;
        }
        crate::remove_tempdir_writable(tmp_dir);
    }
    deny_dir.is_dir().then_some(deny_dir)
}

pub(crate) struct EphemeralCargoHome {
    pub(crate) temp_dir: Option<tempfile::TempDir>,
    pub(crate) cargo_home: PathBuf,
    pub(crate) advisory_dbs_rw: PathBuf,
    pub(crate) orig_cargo_home_ro_paths: Vec<PathBuf>,
}

impl Drop for EphemeralCargoHome {
    fn drop(&mut self) {
        if let Some(td) = self.temp_dir.take() {
            crate::remove_tempdir_writable(td);
        }
    }
}

pub(crate) fn stage_ephemeral_cargo_home_with_advisory_dbs(
    orig_cargo_home: &Path,
) -> Option<EphemeralCargoHome> {
    #[cfg(unix)]
    {
        let direct_db = orig_cargo_home.join("advisory-db");
        let deny_seed = orig_cargo_home
            .join("advisory-dbs")
            .join(CARGO_DENY_DEFAULT_ADVISORY_DB_DIR);
        let source_db = if direct_db.is_dir() {
            direct_db
        } else if deny_seed.is_dir() {
            deny_seed
        } else {
            return None;
        };
        let temp_dir = tempfile::Builder::new()
            .prefix("sumex-cargo-home-")
            .tempdir()
            .ok()?;
        crate::fs_cleanup::write_owner_pid_marker(temp_dir.path());
        let canon_orig = std::fs::canonicalize(orig_cargo_home)
            .unwrap_or_else(|_| orig_cargo_home.to_path_buf());
        let mut orig_cargo_home_ro_paths = Vec::new();
        for entry_name in ALLOWED_CARGO_HOME_ENTRIES {
            let src = orig_cargo_home.join(entry_name);
            if src.symlink_metadata().is_ok() {
                let dst = temp_dir.path().join(entry_name);
                std::os::unix::fs::symlink(&src, &dst).ok()?;
                let ro_target =
                    std::fs::canonicalize(&src).unwrap_or_else(|_| canon_orig.join(entry_name));
                orig_cargo_home_ro_paths.push(ro_target);
            }
        }
        for cache_file in [".package-cache", ".package-cache-mutate"] {
            std::fs::File::create(temp_dir.path().join(cache_file)).ok()?;
        }
        let advisory_dbs_rw = temp_dir.path().join("advisory-dbs");
        let deny_dir = advisory_dbs_rw.join(CARGO_DENY_DEFAULT_ADVISORY_DB_DIR);
        copy_dir_writable(&source_db, &deny_dir).ok()?;
        let cargo_home = temp_dir.path().to_path_buf();
        Some(EphemeralCargoHome {
            temp_dir: Some(temp_dir),
            cargo_home,
            advisory_dbs_rw,
            orig_cargo_home_ro_paths,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = orig_cargo_home;
        None
    }
}

/// Returns `true` when Cargo `config.toml` content enables offline mode via
/// `[net] offline = true` or top-level `net.offline = true`.
pub fn cargo_config_is_offline(config_toml: &str) -> bool {
    let mut in_net = false;
    let mut seen_section = false;
    let mut offline = false;
    for raw_line in config_toml.lines() {
        let no_comment = raw_line.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        if no_comment.starts_with('[') && no_comment.ends_with(']') {
            seen_section = true;
            let section = no_comment
                .get(1..no_comment.len().saturating_sub(1))
                .unwrap_or("")
                .trim();
            in_net = section == "net";
            continue;
        }
        let Some((k, v)) = no_comment.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let matches_key = (in_net && key == "offline") || (!seen_section && key == "net.offline");
        if matches_key {
            if val == "true" {
                offline = true;
            } else if val == "false" {
                offline = false;
            }
        }
    }
    offline
}

fn has_unsafe_git_config_chars(s: &str) -> bool {
    s.contains('\0') || s.contains('\r') || s.contains('\n')
}

fn push_git_config_entry(
    env: &mut BTreeMap<String, String>,
    idx: &mut usize,
    key: String,
    val: String,
) {
    env.insert(format!("GIT_CONFIG_KEY_{idx}"), key);
    env.insert(format!("GIT_CONFIG_VALUE_{idx}"), val);
    *idx = idx.saturating_add(1);
}

fn detect_offline_cargo_env(
    toolchains_root: &Path,
    lookup: &impl Fn(&str) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let cargo_home = lookup("CARGO_HOME")
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let fallback = toolchains_root.join("cargo");
            fallback.is_dir().then_some(fallback)
        });
    let offline_from_env = lookup("CARGO_NET_OFFLINE").is_some_and(|v| {
        let trimmed = v.trim();
        trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
    });
    let offline_from_cfg = cargo_home
        .as_ref()
        .and_then(|ch| std::fs::read_to_string(ch.join("config.toml")).ok())
        .is_some_and(|content| cargo_config_is_offline(&content));
    if !offline_from_env && !offline_from_cfg {
        return env;
    }

    env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
    let Some(ch) = cargo_home else {
        return env;
    };
    let advisory_db = ch.join("advisory-db");
    if !advisory_db.is_dir() {
        return env;
    }
    let Some(db_str) = advisory_db
        .to_str()
        .filter(|s| !has_unsafe_git_config_chars(s))
    else {
        return env;
    };

    let mut idx = 0usize;
    if let Some(count) = lookup("GIT_CONFIG_COUNT").and_then(|v| v.trim().parse::<usize>().ok()) {
        for i in 0..count.min(MAX_INHERITED_GIT_CONFIG_ENTRIES) {
            if let (Some(k), Some(v)) = (
                lookup(&format!("GIT_CONFIG_KEY_{i}")),
                lookup(&format!("GIT_CONFIG_VALUE_{i}")),
            ) {
                push_git_config_entry(&mut env, &mut idx, k, v);
            }
        }
    }

    let instead_of_key = format!("url.file://{db_str}.insteadOf");
    for upstream in [
        "https://github.com/RustSec/advisory-db",
        "https://github.com/RustSec/advisory-db.git",
        "https://github.com/rustsec/advisory-db",
        "https://github.com/rustsec/advisory-db.git",
    ] {
        push_git_config_entry(
            &mut env,
            &mut idx,
            instead_of_key.clone(),
            upstream.to_string(),
        );
    }
    push_git_config_entry(
        &mut env,
        &mut idx,
        "safe.directory".to_string(),
        db_str.to_string(),
    );
    if let Ok(canon) = std::fs::canonicalize(&advisory_db)
        && let Some(canon_str) = canon.to_str()
        && canon_str != db_str
        && !has_unsafe_git_config_chars(canon_str)
    {
        push_git_config_entry(
            &mut env,
            &mut idx,
            "safe.directory".to_string(),
            canon_str.to_string(),
        );
    }
    if let Some(deny_link) = ensure_offline_cargo_deny_advisory_db(&ch, &advisory_db)
        && let Some(deny_str) = deny_link
            .to_str()
            .filter(|s| !has_unsafe_git_config_chars(s))
    {
        push_git_config_entry(
            &mut env,
            &mut idx,
            "safe.directory".to_string(),
            deny_str.to_string(),
        );
    }
    env.insert("GIT_CONFIG_COUNT".to_string(), idx.to_string());
    env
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

/// Ensures `-Dmaven.repo.local=<path>`, `-Daether.syncContext.named.factory=file-lock`,
/// and (when using `file-lock`) `-Daether.syncContext.named.nameMapper=file-gav`
/// are present in `MAVEN_OPTS` without overwriting existing flags or corrupting spaced paths.
pub fn merge_maven_opts(existing: Option<&str>, maven_repo_local: &Path) -> String {
    let repo_flag = format_maven_repo_flag(maven_repo_local);
    let with_repo = merge_maven_flag(existing, &repo_flag);
    let with_lock = merge_maven_flag(Some(&with_repo), MAVEN_FILE_LOCK_FLAG);
    let uses_file_lock = split_quoted_flags(&with_lock)
        .iter()
        .any(|tok| tok.unquoted == MAVEN_FILE_LOCK_FLAG);
    if uses_file_lock {
        let has_file_mapper = split_quoted_flags(&with_lock).iter().any(|tok| {
            tok.unquoted
                .strip_prefix("-Daether.syncContext.named.nameMapper=")
                .is_some_and(|val| val.starts_with("file-"))
        });
        if has_file_mapper {
            with_lock
        } else {
            force_maven_flag(Some(&with_lock), MAVEN_FILE_LOCK_NAME_MAPPER_FLAG)
        }
    } else {
        with_lock
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn issue_254_cargo_config_is_offline_parses_sections_overrides_and_comments() {
        assert!(!cargo_config_is_offline(""));
        assert!(cargo_config_is_offline("[net]\noffline = true\n"));
        assert!(cargo_config_is_offline("net.offline = true\n"));
        assert!(cargo_config_is_offline(
            "[net]\noffline = false\noffline = true # re-enable\n"
        ));
        assert!(!cargo_config_is_offline(
            "[net]\noffline = true\noffline = false\n"
        ));
        assert!(!cargo_config_is_offline(
            "net.offline = true\nnet.offline = false\n"
        ));
        assert!(!cargo_config_is_offline("[net]\n# offline = true\n"));
        assert!(!cargo_config_is_offline("[other]\noffline = true\n"));
        assert!(!cargo_config_is_offline("[build]\nnet.offline = true\n"));
        assert!(!cargo_config_is_offline("[netx\noffline = true\n"));
        assert!(!cargo_config_is_offline("xnet]\noffline = true\n"));
        assert!(!cargo_config_is_offline("malformed_without_equals\n"));
        assert!(has_unsafe_git_config_chars("a\0b"));
        assert!(has_unsafe_git_config_chars("a\rb"));
        assert!(has_unsafe_git_config_chars("a\nb"));
        assert!(!has_unsafe_git_config_chars("/safe/path"));
    }

    #[test]
    fn issue_254_detect_offline_cargo_env_redirects_advisory_db_and_preserves_git_config() {
        let dir = tempfile::tempdir().unwrap();
        let tc = dir.path().join("tc");
        let layout = ToolchainCacheLayout::new(&tc);

        // Online: no CARGO_NET_OFFLINE or GIT_CONFIG_COUNT injected.
        let online_env = layout.env_overrides_with(false, |_| None);
        assert!(!online_env.contains_key("CARGO_NET_OFFLINE"));
        assert!(!online_env.contains_key("GIT_CONFIG_COUNT"));

        // Offline via env without advisory-db: sets CARGO_NET_OFFLINE=true only.
        let env_only = layout.env_overrides_with(false, |k| {
            (k == "CARGO_NET_OFFLINE").then(|| "1".to_string())
        });
        assert_eq!(
            env_only.get("CARGO_NET_OFFLINE").map(String::as_str),
            Some("true")
        );
        assert!(!env_only.contains_key("GIT_CONFIG_COUNT"));

        // Offline via config.toml under toolchains/cargo with symlinked advisory-db.
        let cargo_home = tc.join("cargo");
        let real_db = dir.path().join("real-advisory-db");
        let nested_adv_dir = real_db.join("crates").join("demo");
        std::fs::create_dir_all(&cargo_home).unwrap();
        std::fs::create_dir_all(&nested_adv_dir).unwrap();
        let src_adv = nested_adv_dir.join("ADV.md");
        std::fs::write(&src_adv, "orig").unwrap();
        let src_writable = real_db.join("EXISTING_RW.md");
        std::fs::write(&src_writable, "rw").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&src_adv, std::fs::Permissions::from_mode(0o444)).unwrap();
            std::fs::set_permissions(&src_writable, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            std::os::unix::fs::symlink(&src_adv, real_db.join("skip-me-link")).unwrap();
        }
        std::fs::write(cargo_home.join("config.toml"), "[net]\noffline = true\n").unwrap();
        let db_link = cargo_home.join("advisory-db");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_db, &db_link).unwrap();
        #[cfg(not(unix))]
        std::fs::create_dir_all(&db_link).unwrap();

        let offline_env = layout.env_overrides_with(false, |k| match k {
            "CARGO_HOME" => Some("   ".to_string()),
            "GIT_CONFIG_COUNT" => Some("1".to_string()),
            "GIT_CONFIG_KEY_0" => Some("core.autocrlf".to_string()),
            "GIT_CONFIG_VALUE_0" => Some("false".to_string()),
            _ => None,
        });
        assert_eq!(
            offline_env.get("CARGO_NET_OFFLINE").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            offline_env.get("GIT_CONFIG_KEY_0").map(String::as_str),
            Some("core.autocrlf")
        );
        assert_eq!(
            offline_env.get("GIT_CONFIG_VALUE_0").map(String::as_str),
            Some("false")
        );
        let db_str = db_link.to_str().unwrap();
        let expected_instead = format!("url.file://{db_str}.insteadOf");
        assert_eq!(
            offline_env.get("GIT_CONFIG_KEY_1").map(String::as_str),
            Some(expected_instead.as_str())
        );
        assert_eq!(
            offline_env.get("GIT_CONFIG_VALUE_1").map(String::as_str),
            Some("https://github.com/RustSec/advisory-db")
        );
        assert_eq!(
            offline_env.get("GIT_CONFIG_VALUE_2").map(String::as_str),
            Some("https://github.com/RustSec/advisory-db.git")
        );
        assert_eq!(
            offline_env.get("GIT_CONFIG_VALUE_3").map(String::as_str),
            Some("https://github.com/rustsec/advisory-db")
        );
        assert_eq!(
            offline_env.get("GIT_CONFIG_VALUE_4").map(String::as_str),
            Some("https://github.com/rustsec/advisory-db.git")
        );
        assert_eq!(
            offline_env.get("GIT_CONFIG_KEY_5").map(String::as_str),
            Some("safe.directory")
        );
        assert_eq!(
            offline_env.get("GIT_CONFIG_VALUE_5").map(String::as_str),
            Some(db_str)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let canon = std::fs::canonicalize(&db_link).unwrap();
            let deny_dir = cargo_home
                .join("advisory-dbs")
                .join(CARGO_DENY_DEFAULT_ADVISORY_DB_DIR);
            assert!(deny_dir.is_dir());
            assert!(
                !deny_dir
                    .symlink_metadata()
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert!(!deny_dir.join("skip-me-link").exists());
            let copied_adv = deny_dir.join("crates").join("demo").join("ADV.md");
            let copied_rw = deny_dir.join("EXISTING_RW.md");
            assert_eq!(std::fs::read_to_string(&copied_adv).unwrap(), "orig");
            assert_ne!(
                std::fs::metadata(&copied_adv).unwrap().permissions().mode() & 0o200,
                0
            );
            assert_ne!(
                std::fs::metadata(&copied_rw).unwrap().permissions().mode() & 0o200,
                0
            );
            // Writing to the staged copy must succeed without mutating real_db.
            std::fs::write(&copied_adv, "updated").unwrap();
            assert_eq!(std::fs::read_to_string(&src_adv).unwrap(), "orig");
            assert_eq!(
                offline_env.get("GIT_CONFIG_KEY_6").map(String::as_str),
                Some("safe.directory")
            );
            assert_eq!(
                offline_env.get("GIT_CONFIG_VALUE_6").map(String::as_str),
                Some(canon.to_str().unwrap())
            );
            assert_eq!(
                offline_env.get("GIT_CONFIG_KEY_7").map(String::as_str),
                Some("safe.directory")
            );
            assert_eq!(
                offline_env.get("GIT_CONFIG_VALUE_7").map(String::as_str),
                Some(deny_dir.to_str().unwrap())
            );
            assert_eq!(
                offline_env.get("GIT_CONFIG_COUNT").map(String::as_str),
                Some("8")
            );
            // Idempotent when writable directory already exists (preserves local writes).
            assert_eq!(
                ensure_offline_cargo_deny_advisory_db(&cargo_home, &db_link),
                Some(deny_dir.clone())
            );
            assert_eq!(std::fs::read_to_string(&copied_adv).unwrap(), "updated");
            // Upgrades a pre-existing symlink to a real writable copy.
            let upgrade_cargo = dir.path().join("upgrade-cargo");
            let upgrade_dbs = upgrade_cargo.join("advisory-dbs");
            std::fs::create_dir_all(&upgrade_dbs).unwrap();
            let upgrade_deny = upgrade_dbs.join(CARGO_DENY_DEFAULT_ADVISORY_DB_DIR);
            std::os::unix::fs::symlink(&real_db, &upgrade_deny).unwrap();
            assert_eq!(
                ensure_offline_cargo_deny_advisory_db(&upgrade_cargo, &db_link),
                Some(upgrade_deny.clone())
            );
            assert!(
                !upgrade_deny
                    .symlink_metadata()
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_ne!(
                std::fs::metadata(upgrade_deny.join("crates").join("demo").join("ADV.md"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o200,
                0
            );
            // Returns None and leaves no temp dir when source advisory-db cannot be read.
            let missing_cargo = dir.path().join("missing-src-cargo");
            assert_eq!(
                ensure_offline_cargo_deny_advisory_db(
                    &missing_cargo,
                    &dir.path().join("does-not-exist")
                ),
                None
            );
            let tmp_leftovers: Vec<_> = std::fs::read_dir(missing_cargo.join("advisory-dbs"))
                .unwrap()
                .collect();
            assert!(tmp_leftovers.is_empty());
            // Returns None when advisory-dbs cannot be created (blocked by regular file).
            let blocked_cargo = dir.path().join("blocked-cargo");
            std::fs::create_dir_all(&blocked_cargo).unwrap();
            std::fs::write(blocked_cargo.join("advisory-dbs"), b"not-a-dir").unwrap();
            assert_eq!(
                ensure_offline_cargo_deny_advisory_db(&blocked_cargo, &db_link),
                None
            );
        }

        // End-to-end offline git clone using the emitted GIT_CONFIG_* redirect.
        let run_git = |cwd: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(cwd)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&real_db, &["init", "-b", "main"]);
        run_git(&real_db, &["config", "user.email", "ci@sumex.dev"]);
        run_git(&real_db, &["config", "user.name", "Sumex"]);
        run_git(&real_db, &["config", "commit.gpgsign", "false"]);
        std::fs::write(real_db.join("README.md"), "advisories").unwrap();
        run_git(&real_db, &["add", "."]);
        run_git(&real_db, &["commit", "-m", "seed"]);

        let clone_dest = dir.path().join("cloned-db");
        let clone_out = Command::new("git")
            .env_clear()
            .envs(&offline_env)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .args([
                "clone",
                "--depth=1",
                "https://github.com/RustSec/advisory-db",
                clone_dest.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            clone_out.status.success(),
            "offline redirected git clone failed: {}",
            String::from_utf8_lossy(&clone_out.stderr)
        );
        assert!(clone_dest.join("README.md").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn issue_300_stage_ephemeral_cargo_home_isolates_advisory_dbs_and_package_caches() {
        let dir = tempfile::tempdir().unwrap();
        let orig = dir.path().join("orig-cargo");
        std::fs::create_dir_all(orig.join("advisory-db")).unwrap();
        std::fs::write(orig.join("advisory-db/db.toml"), "ok = true\n").unwrap();
        std::fs::create_dir_all(orig.join("registry")).unwrap();
        std::fs::write(orig.join("config.toml"), "[net]\noffline = true\n").unwrap();
        std::fs::write(orig.join(".package-cache"), "orig-cache").unwrap();
        std::fs::write(orig.join(".package-cache-mutate"), "orig-mutate").unwrap();
        std::fs::write(orig.join("credentials"), "secret-old").unwrap();
        std::fs::write(orig.join("credentials.toml"), "secret-new").unwrap();
        std::fs::write(orig.join("token"), "secret-tok").unwrap();

        let eph = stage_ephemeral_cargo_home_with_advisory_dbs(&orig)
            .expect("expected ephemeral CARGO_HOME");
        let eph_path = eph.cargo_home.clone();
        assert_eq!(eph.advisory_dbs_rw, eph_path.join("advisory-dbs"));
        let canon_orig = std::fs::canonicalize(&orig).unwrap();
        assert!(
            eph.orig_cargo_home_ro_paths
                .contains(&canon_orig.join("config.toml"))
        );
        assert!(
            eph.orig_cargo_home_ro_paths
                .contains(&canon_orig.join("registry"))
        );
        assert!(
            eph.orig_cargo_home_ro_paths
                .contains(&canon_orig.join("advisory-db"))
        );
        assert!(!eph.orig_cargo_home_ro_paths.contains(&canon_orig));
        for forbidden in ["credentials", "credentials.toml", "token"] {
            assert!(
                !eph_path.join(forbidden).exists()
                    && eph_path.join(forbidden).symlink_metadata().is_err(),
                "must not symlink {forbidden} into ephemeral CARGO_HOME"
            );
            assert!(
                !eph.orig_cargo_home_ro_paths
                    .contains(&canon_orig.join(forbidden)),
                "must not grant Landlock RO to {forbidden}"
            );
        }
        assert!(
            eph.advisory_dbs_rw
                .join(CARGO_DENY_DEFAULT_ADVISORY_DB_DIR)
                .join("db.toml")
                .is_file()
        );
        // Writable copy in ephemeral dir does not touch orig/advisory-dbs.
        std::fs::write(eph.advisory_dbs_rw.join("db.lock"), "lock").unwrap();
        assert!(!orig.join("advisory-dbs").exists());
        // Other entries are symlinked to orig.
        assert!(
            std::fs::symlink_metadata(eph_path.join("config.toml"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::symlink_metadata(eph_path.join("registry"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // .package-cache* are fresh non-symlink files so writes never mutate orig.
        for cache_file in [".package-cache", ".package-cache-mutate"] {
            let p = eph_path.join(cache_file);
            assert!(
                !std::fs::symlink_metadata(&p)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read(&p).unwrap().len(), 0);
        }
        drop(eph);
        assert!(!eph_path.exists());

        // Missing advisory DB returns None.
        let empty = dir.path().join("empty-cargo");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(stage_ephemeral_cargo_home_with_advisory_dbs(&empty).is_none());

        // Also seeds from advisory-dbs/<CARGO_DENY_DEFAULT_ADVISORY_DB_DIR> when advisory-db is absent.
        let deny_only = dir.path().join("deny-only-cargo");
        let seed_dir = deny_only
            .join("advisory-dbs")
            .join(CARGO_DENY_DEFAULT_ADVISORY_DB_DIR);
        std::fs::create_dir_all(&seed_dir).unwrap();
        std::fs::write(seed_dir.join("marker.txt"), "seed").unwrap();
        let eph2 = stage_ephemeral_cargo_home_with_advisory_dbs(&deny_only)
            .expect("expected ephemeral CARGO_HOME from deny seed");
        assert!(
            eph2.advisory_dbs_rw
                .join(CARGO_DENY_DEFAULT_ADVISORY_DB_DIR)
                .join("marker.txt")
                .is_file()
        );
    }

    #[test]
    fn issue_402_merge_maven_opts_replaces_non_file_name_mapper_when_using_file_lock() {
        let repo = Path::new("/var/cache/m2");
        let replaced = merge_maven_opts(Some("-Daether.syncContext.named.nameMapper=gav"), repo);
        assert!(replaced.contains("-Daether.syncContext.named.factory=file-lock"));
        assert!(replaced.contains("-Daether.syncContext.named.nameMapper=file-gav"));
        assert!(!replaced.contains("nameMapper=gav"));

        let kept_file_mapper = merge_maven_opts(
            Some("-Daether.syncContext.named.nameMapper=file-hgav"),
            repo,
        );
        assert!(kept_file_mapper.contains("-Daether.syncContext.named.factory=file-lock"));
        assert!(kept_file_mapper.contains("-Daether.syncContext.named.nameMapper=file-hgav"));
        assert!(!kept_file_mapper.contains("nameMapper=file-gav"));

        let kept_rwlock = merge_maven_opts(
            Some(
                "-Daether.syncContext.named.factory=rwlock-local -Daether.syncContext.named.nameMapper=gav",
            ),
            repo,
        );
        assert!(kept_rwlock.contains("-Daether.syncContext.named.factory=rwlock-local"));
        assert!(kept_rwlock.contains("-Daether.syncContext.named.nameMapper=gav"));
        assert!(!kept_rwlock.contains("file-lock"));
        assert!(!kept_rwlock.contains("file-gav"));
    }
}
