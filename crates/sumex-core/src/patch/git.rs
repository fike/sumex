// SPDX-License-Identifier: Apache-2.0

use super::PatchError;
use super::index::{
    io_err_with_rel_path, should_descend_workspace_entry, walkdir_io_err_with_rel_path,
};
use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::process::Command;
use walkdir::WalkDir;

/// Maximum stderr bytes retained from `git archive` / `tar` subprocesses (64 KiB).
pub(super) const MAX_CAPTURED_STDERR_BYTES: u64 = 65_536;
pub(super) fn validate_base_commit(commit: &str) -> Result<(), PatchError> {
    crate::boundary::SafeGitRev::parse(commit)
        .map(|_| ())
        .map_err(|_| PatchError::UnsafePath(format!("unsafe base_commit: {commit}")))
}

/// Git environment variables scrubbed before spawning untrusted or internal Git commands.
pub const SCRUBBED_GIT_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_ATTR_NOSYSTEM",
    "GIT_EXTERNAL_DIFF",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PAGER",
    "GIT_ASKPASS",
    "GIT_EDITOR",
];

/// Returns `true` for indexed Git config override variables (`GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*`).
pub fn is_scrubbed_git_config_env(name: &str) -> bool {
    name.starts_with("GIT_CONFIG_KEY_") || name.starts_with("GIT_CONFIG_VALUE_")
}

/// Returns `true` if `oid` is a valid 40-char SHA-1 or 64-char SHA-256 hex object ID.
pub fn is_valid_git_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64) && oid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` if `repo` is a strict `owner/name` repository slug safe for Git and URL paths.
pub fn is_safe_repo_slug(repo: &str) -> bool {
    if repo.contains("..") {
        return false;
    }
    let mut parts = repo.split('/');
    let Some(owner) = parts.next() else {
        return false;
    };
    let Some(name) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [owner, name].into_iter().all(|seg| {
        !seg.is_empty()
            && !seg.starts_with('-')
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    })
}

pub(super) fn parse_verified_tree_oid(output: &std::process::Output) -> Result<String, PatchError> {
    if !output.status.success() {
        return Err(
            std::io::Error::other(String::from_utf8_lossy(&output.stderr).to_string()).into(),
        );
    }
    let tree_oid = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !is_valid_git_oid(&tree_oid) {
        return Err(std::io::Error::other(format!("unexpected git tree oid: {tree_oid}")).into());
    }
    Ok(tree_oid)
}

pub(super) fn is_git_repo(p: &Path) -> bool {
    p.join(".git").exists() || (p.join("HEAD").is_file() && p.join("objects").is_dir())
}

/// Scrubs hostile Git override environment variables and disables global/system config and prompts.
pub fn scrub_git_env(cmd: &mut Command, env_keys: impl IntoIterator<Item = OsString>) {
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    for key in env_keys {
        if let Some(s) = key.to_str()
            && is_scrubbed_git_config_env(s)
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("LC_ALL", "C");
    cmd.env("LANGUAGE", "C");
}

/// Returns a canonicalized path string suitable for Git's `-c safe.directory=<path>` flag,
/// or `None` if the path is empty, wildcard (`*`), or contains NUL/newline control characters.
pub fn safe_directory_for_path(cwd: &Path) -> Option<String> {
    if cwd.as_os_str().is_empty() {
        return None;
    }
    let canon = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let raw = canon.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if stripped.is_empty() || stripped == "*" || stripped.contains(['\0', '\n', '\r']) {
        return None;
    }
    Some(stripped.to_string())
}

pub(super) fn is_git_ownership_error(err: &PatchError) -> bool {
    err.to_string()
        .to_ascii_lowercase()
        .contains("dubious ownership")
}

pub(super) fn git_command(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd);
    scrub_git_env(&mut cmd, std::env::vars_os().map(|(k, _)| k));
    if let Some(safe_dir) = safe_directory_for_path(cwd) {
        cmd.arg("-c").arg(format!("safe.directory={safe_dir}"));
    }
    cmd
}

pub(super) fn resolve_git_commit_oid(repo: &Path, commit: &str) -> Result<String, PatchError> {
    validate_base_commit(commit)?;
    let commit_spec = format!("{commit}^{{commit}}");
    let rev_out = git_command(repo)
        .args(["rev-parse", "--verify", "--end-of-options", &commit_spec])
        .output()?;
    Ok(parse_verified_tree_oid(&rev_out)?.to_ascii_lowercase())
}

pub(super) fn extract_git_commit(repo: &Path, commit: &str, dst: &Path) -> Result<(), PatchError> {
    validate_base_commit(commit)?;
    let tree_spec = format!("{commit}^{{tree}}");
    let rev_out = git_command(repo)
        .args(["rev-parse", "--verify", "--end-of-options", &tree_spec])
        .output()?;
    let tree_oid = parse_verified_tree_oid(&rev_out)?;

    let git_child = git_command(repo)
        .args(["archive", "--format=tar", &tree_oid, "--"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    run_streaming_tar_pipeline(git_child, Path::new("tar"), dst)
}

pub(super) fn tar_extract_args() -> &'static [&'static str] {
    &["-xf", "-", "--no-same-owner", "--no-same-permissions"]
}

pub(super) fn read_bounded_stream(
    mut reader: impl Read,
    max_bytes: u64,
) -> std::io::Result<Vec<u8>> {
    let cap = max_bytes as usize;
    let mut tail = Vec::new();
    let mut chunk = [0u8; 8192];
    while let n @ 1.. = reader.read(&mut chunk)? {
        let slice = chunk.get(..n).unwrap_or(&[]);
        if slice.len() >= cap {
            tail.clear();
            let start = slice.len() - cap;
            tail.extend_from_slice(slice.get(start..).unwrap_or(&[]));
        } else {
            let overflow = tail.len().saturating_add(slice.len()).saturating_sub(cap);
            tail.drain(..overflow);
            tail.extend_from_slice(slice);
        }
    }
    Ok(tail)
}

pub(super) fn run_streaming_tar_pipeline(
    mut producer: std::process::Child,
    tar_program: &Path,
    dst: &Path,
) -> Result<(), PatchError> {
    let stdout = producer
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("missing git archive stdout pipe"))?;
    let stderr = producer
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("missing git archive stderr pipe"))?;
    let stderr_thread =
        std::thread::spawn(move || read_bounded_stream(stderr, MAX_CAPTURED_STDERR_BYTES));
    let mut tar_child = match Command::new(tar_program)
        .args(tar_extract_args())
        .current_dir(dst)
        .stdin(stdout)
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            let _ = producer.kill();
            let _ = producer.wait();
            let _ = stderr_thread.join();
            return Err(e.into());
        }
    };
    let tar_stderr_thread = tar_child
        .stderr
        .take()
        .map(|err| std::thread::spawn(move || read_bounded_stream(err, MAX_CAPTURED_STDERR_BYTES)));
    let tar_status = tar_child.wait()?;
    let producer_status = producer.wait()?;
    let stderr_bytes = stderr_thread
        .join()
        .map_err(|_| std::io::Error::other("stderr reader thread panicked"))??;
    let tar_stderr_bytes = match tar_stderr_thread {
        Some(handle) => handle
            .join()
            .map_err(|_| std::io::Error::other("tar stderr reader thread panicked"))??,
        None => Vec::new(),
    };
    if !producer_status.success() {
        return Err(
            std::io::Error::other(String::from_utf8_lossy(&stderr_bytes).to_string()).into(),
        );
    }
    if !tar_status.success() {
        let tar_msg = String::from_utf8_lossy(&tar_stderr_bytes);
        let trimmed = tar_msg.trim();
        let msg = if trimmed.is_empty() {
            "tar extract failed".to_string()
        } else {
            format!("tar extract failed: {trimmed}")
        };
        return Err(std::io::Error::other(msg).into());
    }
    Ok(())
}

pub(super) fn copy_tree(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    copy_tree_with_filter(src, dst, true)
}

pub(super) fn copy_tree_with_filter(
    src: &Path,
    dst: &Path,
    filter_noise: bool,
) -> Result<(), std::io::Error> {
    for entry_res in WalkDir::new(src)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| !filter_noise || should_descend_workspace_entry(e, Some(".sumex-data")))
    {
        let entry = entry_res.map_err(|e| walkdir_io_err_with_rel_path(e, src))?;
        let Ok(rel) = entry.path().strip_prefix(src) else {
            continue;
        };
        let target = dst.join(rel);
        if entry.path_is_symlink() {
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p).map_err(|e| io_err_with_rel_path(e, rel))?;
            }
            let link_target =
                std::fs::read_link(entry.path()).map_err(|e| io_err_with_rel_path(e, rel))?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(link_target, &target)
                .map_err(|e| io_err_with_rel_path(e, rel))?;
        } else if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target).map_err(|e| io_err_with_rel_path(e, rel))?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p).map_err(|e| io_err_with_rel_path(e, rel))?;
            }
            std::fs::copy(entry.path(), &target).map_err(|e| io_err_with_rel_path(e, rel))?;
        }
    }
    Ok(())
}
