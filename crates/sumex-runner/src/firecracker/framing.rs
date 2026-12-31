// SPDX-License-Identifier: Apache-2.0

use super::vsock::{MAX_VSOCK_OUTPUT_BYTES, find_bytes};
use crate::RunnerError;
use base64::Engine as _;
use std::path::Path;
use ulid::Ulid;

pub(super) const MAX_WORKSPACE_TAR_BYTES: usize = 33_554_432;
pub(super) fn generate_random_nonce_hex() -> String {
    let mut bytes = [0u8; 16];
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(&mut bytes).is_ok()
        {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let a = Ulid::generate().0;
    let b = Ulid::generate().0;
    format!("{:032x}", a ^ b.rotate_left(64))
}

pub(super) fn generate_short_nonce_hex() -> String {
    let hex = generate_random_nonce_hex();
    hex.get(..12).unwrap_or(&hex).to_string()
}

#[derive(Debug, Clone)]
pub struct FramingMarkers {
    pub script_eof: String,
    pub tar_eof: String,
    pub out_start: String,
    pub err_start: String,
    pub outputs_start: String,
    pub exit_prefix: String,
}

impl FramingMarkers {
    pub fn from_marker_tag(tag: &str) -> Self {
        Self {
            script_eof: format!("__SUMEX_SCRIPT_EOF_{tag}__"),
            tar_eof: format!("__SUMEX_TAR_{tag}__"),
            out_start: format!("__SUMEX_OUT_{tag}__"),
            err_start: format!("__SUMEX_ERR_{tag}__"),
            outputs_start: format!("__SUMEX_OUTS_{tag}__"),
            exit_prefix: format!("__SUMEX_EXIT_{tag}__:"),
        }
    }

    pub(super) fn random() -> Self {
        Self::from_marker_tag(&generate_random_nonce_hex())
    }
}

/// Firecracker microVM runner with a concurrent multi-slot warm snapshot pool:
/// - Pre-warms per-slot memory snapshots (`slot_{id}/vmstate.snap` + `mem.snap`).
pub(super) struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("workspace archive exceeded {} byte limit", self.limit),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn pack_workspace_base64(root: &Path) -> Result<String, RunnerError> {
    pack_workspace_base64_with_limit(root, MAX_WORKSPACE_TAR_BYTES)
}

pub(super) fn pack_workspace_base64_with_limit(
    root: &Path,
    max_tar_bytes: usize,
) -> Result<String, RunnerError> {
    let mut writer = BoundedVecWriter {
        buf: Vec::new(),
        limit: max_tar_bytes,
    };
    {
        let mut builder = tar::Builder::new(&mut writer);
        builder.follow_symlinks(false);
        builder.append_dir_all(".", root).map_err(|e| {
            if e.kind() == std::io::ErrorKind::FileTooLarge {
                RunnerError::Firecracker(e.to_string())
            } else {
                RunnerError::from(e)
            }
        })?;
        builder.finish().map_err(|e| {
            if e.kind() == std::io::ErrorKind::FileTooLarge {
                RunnerError::Firecracker(e.to_string())
            } else {
                RunnerError::from(e)
            }
        })?;
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(&writer.buf))
}

pub struct FramedGuestOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub outputs_b64: Option<Vec<u8>>,
    pub exit_code: i32,
}

#[cfg(test)]
pub(super) fn parse_framed_output_bytes(
    raw: &[u8],
    markers: &FramingMarkers,
) -> Result<(Vec<u8>, Vec<u8>, i32), RunnerError> {
    let parsed = parse_framed_output_with_outputs(raw, markers, false)?;
    Ok((parsed.stdout, parsed.stderr, parsed.exit_code))
}

pub(super) fn split_once_bytes<'a>(
    haystack: &'a [u8],
    delim: &[u8],
    missing_msg: &str,
) -> Result<(&'a [u8], &'a [u8]), RunnerError> {
    let pos =
        find_bytes(haystack, delim).ok_or_else(|| RunnerError::Firecracker(missing_msg.into()))?;
    let head = haystack.get(..pos).unwrap_or_default();
    let tail = haystack.get(pos + delim.len()..).unwrap_or_default();
    Ok((head, tail))
}

pub fn parse_framed_output_with_outputs(
    raw: &[u8],
    markers: &FramingMarkers,
    expect_outputs: bool,
) -> Result<FramedGuestOutput, RunnerError> {
    let out_delim = format!("{}\n", markers.out_start);
    let err_delim = format!("{}\n", markers.err_start);
    let outs_delim = format!("{}\n", markers.outputs_start);
    let exit_prefix = markers.exit_prefix.as_bytes();

    let (_, after_out) = split_once_bytes(
        raw,
        out_delim.as_bytes(),
        "missing stdout framing delimiter in guest response",
    )?;
    let (stdout, after_err) = split_once_bytes(
        after_out,
        err_delim.as_bytes(),
        "missing stderr framing delimiter in guest response",
    )?;

    let (stderr, outputs_b64, exit_part) = if expect_outputs {
        let (stderr, after_outs) = split_once_bytes(
            after_err,
            outs_delim.as_bytes(),
            "missing outputs framing delimiter in guest response",
        )?;
        let (outs_slice, exit_part) = split_once_bytes(
            after_outs,
            exit_prefix,
            "missing exit-code framing delimiter in guest response",
        )?;
        (stderr, Some(outs_slice.to_vec()), exit_part)
    } else {
        let (stderr, exit_part) = split_once_bytes(
            after_err,
            exit_prefix,
            "missing exit-code framing delimiter in guest response",
        )?;
        (stderr, None, exit_part)
    };

    let nl_pos = exit_part.iter().position(|&b| b == b'\n').ok_or_else(|| {
        RunnerError::Firecracker("incomplete exit-code line in guest response".into())
    })?;
    let exit_line =
        std::str::from_utf8(exit_part.get(..nl_pos).unwrap_or_default()).map_err(|e| {
            RunnerError::Firecracker(format!("non-UTF-8 exit code in guest response: {e}"))
        })?;
    let exit_code = exit_line.trim().parse::<i32>().map_err(|e| {
        RunnerError::Firecracker(format!("invalid guest exit code '{exit_line}': {e}"))
    })?;

    Ok(FramedGuestOutput {
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
        outputs_b64,
        exit_code,
    })
}

pub fn extract_outputs_from_tar_b64(
    raw_b64: &[u8],
    ws_root: &Path,
    matcher: &sumex_core::patch::OutputMatcher,
) -> Result<(), RunnerError> {
    let trimmed = std::str::from_utf8(raw_b64)
        .map_err(|e| RunnerError::Firecracker(format!("non-UTF-8 guest output base64: {e}")))?
        .trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let tar_bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed.as_bytes())
        .map_err(|e| RunnerError::Firecracker(format!("invalid guest output base64: {e}")))?;
    let mut archive = tar::Archive::new(std::io::Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| RunnerError::Firecracker(format!("invalid guest output tar: {e}")))?;
    let mut total_extracted: usize = 0;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| {
            RunnerError::Firecracker(format!("corrupt guest output tar entry: {e}"))
        })?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
            let bad_path = entry
                .path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "<unknown>".to_string());
            return Err(RunnerError::Firecracker(format!(
                "guest output archive contained non-regular entry '{bad_path}' ({entry_type:?})"
            )));
        }
        let norm_str = {
            let raw_rel = entry.path_bytes();
            let raw_rel_str = std::str::from_utf8(raw_rel.as_ref()).map_err(|_| {
                RunnerError::Firecracker("non-UTF-8 path in guest output archive".into())
            })?;
            raw_rel_str
                .strip_prefix("./")
                .unwrap_or(raw_rel_str)
                .to_string()
        };
        if norm_str.is_empty() || norm_str == "." {
            continue;
        }
        if Path::new(&norm_str).components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(RunnerError::Firecracker(format!(
                "unsafe path '{norm_str}' in guest output archive"
            )));
        }
        if !matcher.is_match(Path::new(&norm_str)) {
            continue;
        }
        let mode = entry
            .header()
            .mode()
            .map_err(|e| RunnerError::Firecracker(format!("invalid mode for '{norm_str}': {e}")))?;
        let remaining = MAX_VSOCK_OUTPUT_BYTES.saturating_sub(total_extracted);
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(&mut entry, remaining.saturating_add(1) as u64),
            &mut bytes,
        )?;
        if bytes.len() > remaining {
            return Err(RunnerError::Firecracker(format!(
                "guest output archive exceeded {MAX_VSOCK_OUTPUT_BYTES} byte extraction limit"
            )));
        }
        total_extracted = total_extracted.saturating_add(bytes.len());
        sumex_core::patch::write_safe_output_file(ws_root, &norm_str, &bytes, mode)?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn parse_framed_output(
    raw: &str,
    markers: &FramingMarkers,
) -> Result<(String, String, i32), RunnerError> {
    let (stdout, stderr, code) = parse_framed_output_bytes(raw.as_bytes(), markers)?;
    Ok((
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
        code,
    ))
}
