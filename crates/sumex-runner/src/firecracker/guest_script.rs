// SPDX-License-Identifier: Apache-2.0

use super::framing::FramingMarkers;
use crate::RunnerError;
use std::path::Path;
use sumex_core::StepSpec;
use sumex_diff::has_windows_drive_prefix;

pub(super) fn validate_guest_workdir(raw: &str) -> Result<String, RunnerError> {
    if raw.contains('\0')
        || raw.starts_with('\\')
        || has_windows_drive_prefix(raw)
        || raw.split('\\').any(|s| s == "..")
    {
        return Err(RunnerError::InvalidWorkdir(raw.to_string()));
    }
    let mut clean_parts: Vec<String> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            std::path::Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if clean_parts.is_empty() && s.starts_with('-') {
                    return Err(RunnerError::InvalidWorkdir(raw.to_string()));
                }
                clean_parts.push(s.into_owned());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(RunnerError::InvalidWorkdir(raw.to_string()));
            }
        }
    }
    if clean_parts.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(clean_parts.join("/"))
    }
}

pub(super) fn is_posix_env_ident(key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.first().is_some_and(|b| !b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

pub(super) fn glob_to_find_path_pattern(glob: &str) -> String {
    let trimmed = glob.trim().strip_prefix("./").unwrap_or(glob.trim());
    let normalized = if trimmed.contains('{') || trimmed.contains('}') {
        let static_prefix = trimmed
            .split(['{', '*', '?', '['])
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        if static_prefix.is_empty() {
            "*".to_string()
        } else {
            format!("{static_prefix}/*")
        }
    } else {
        trimmed
            .replace("/**/", "/*")
            .replace("**/", "*")
            .replace("**", "*")
    };
    format!("./{}", normalized.trim_start_matches('/'))
}

#[cfg(test)]
pub(super) fn build_guest_script(
    tar_b64: &str,
    step: &StepSpec,
    markers: &FramingMarkers,
) -> Result<String, RunnerError> {
    build_guest_script_with_uid(tar_b64, step, markers, None)
}

pub(super) fn build_guest_script_with_uid(
    tar_b64: &str,
    step: &StepSpec,
    markers: &FramingMarkers,
    guest_unprivileged_uid: Option<u32>,
) -> Result<String, RunnerError> {
    let commands = step.effective_commands();
    if commands.is_empty()
        || commands
            .iter()
            .any(|argv| argv.first().is_none_or(|p| p.trim().is_empty()))
    {
        return Err(RunnerError::EmptyCommand(step.id.clone()));
    }
    let rel_workdir = validate_guest_workdir(&step.workdir)?;
    let workdir = shell_escape(&rel_workdir);

    let mut env_exports = String::new();
    let mut env_prefix_args: Vec<String> = Vec::new();
    for (k, v) in &step.env {
        if crate::is_denied_static_env_var(k)
            || crate::is_protected_runner_env_var(k)
            || v.contains('\0')
        {
            continue;
        }
        if is_posix_env_ident(k) {
            env_exports.push_str(&format!("export {k}={}\n", shell_escape(v)));
        } else {
            env_prefix_args.push(shell_escape(&format!("{k}={v}")));
        }
    }
    let env_prefix = if env_prefix_args.is_empty() {
        String::new()
    } else {
        format!("env -- {} ", env_prefix_args.join(" "))
    };
    let (drop_setup, drop_prefix) = match guest_unprivileged_uid.filter(|&u| u != 0) {
        Some(uid) => (
            format!("chmod 0600 /tmp/_sout /tmp/_serr\nchown -R {uid}:{uid} /tmp/ws\n"),
            format!("setpriv --reuid={uid} --regid={uid} --clear-groups -- "),
        ),
        None => (String::new(), String::new()),
    };

    let mut cmds_block = String::from("EC=0\n");
    for argv in commands {
        let cmd_str = shell_join(argv);
        cmds_block.push_str(&format!(
            "if [ \"$EC\" -eq 0 ]; then\n  {drop_prefix}{env_prefix}{cmd_str} </dev/null >>/tmp/_sout 2>>/tmp/_serr\n  EC=$?\nfi\n"
        ));
    }

    let outputs_block = if step.outputs.is_empty() {
        String::new()
    } else {
        let path_exprs: Vec<String> = step
            .outputs
            .iter()
            .map(|glob| format!("-path {}", shell_escape(&glob_to_find_path_pattern(glob))))
            .collect();
        let find_filter = path_exprs.join(" -o ");
        format!(
            "echo '{}'\n\
             if [ \"$EC\" -eq 0 ]; then (cd /tmp/ws && find . -path ./.git -prune -o -type f \\( {find_filter} \\) -print0 > /tmp/_olist && [ -s /tmp/_olist ] && tar -cf - --null -T /tmp/_olist 2>/dev/null | base64 | tr -d '\\n') || true; fi\n\
             echo ''\n",
            markers.outputs_start
        )
    };
    Ok(format!(
        "mount -t tmpfs tmpfs /tmp 2>/dev/null || true\n\
         umask 077\n\
         cat <<'{}' > /tmp/_step.sh\n\
         mkdir -p /tmp/ws && cd /tmp/ws\n\
         base64 -d <<'{}' | tar -xf -\n\
         {tar_b64}\n\
         {}\n\
         : > /tmp/_sout\n\
         : > /tmp/_serr\n\
         {drop_setup}\
         (\n\
         cd -- {workdir} || exit 1\n\
         {env_exports}\
         {cmds_block}\
         exit \"$EC\"\n\
         )\n\
         EC=$?\n\
         echo '{}'\n\
         cat /tmp/_sout\n\
         echo '{}'\n\
         cat /tmp/_serr\n\
         {outputs_block}\
         echo \"{}$EC\"\n\
         {}\n\
         chmod 0600 /tmp/_step.sh\n\
         /bin/sh /tmp/_step.sh </dev/null\n\
         rm -f /tmp/_step.sh\n\
         exit\n",
        markers.script_eof,
        markers.tar_eof,
        markers.tar_eof,
        markers.out_start,
        markers.err_start,
        markers.exit_prefix,
        markers.script_eof,
    ))
}

pub(super) fn shell_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(super) fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| shell_escape(a))
        .collect::<Vec<_>>()
        .join(" ")
}
