// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::ops::ControlFlow;
use sumex_core::patch::{
    FileDelta, FileDeltaOp, VirtualWorkspace, contains_git_binary_patch,
    extract_touched_paths_from_diff,
};

const MAX_FUZZ_MATERIALIZE_BYTES: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    let diff_str = String::from_utf8_lossy(data);
    sumex_diff::visit_diff_header_lines(&diff_str, |line, _is_git| {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let _ = sumex_diff::parse_diff_git_paths(rest);
        } else if let Some(rest) = line.strip_prefix("@@ ") {
            let _ = sumex_diff::parse_hunk_header(rest);
        } else {
            let _ = sumex_diff::parse_diff_header_path(line);
        }
        ControlFlow::Continue(())
    });
    let _ = extract_touched_paths_from_diff(&diff_str);
    let _ = contains_git_binary_patch(&diff_str);

    if data.len() <= MAX_FUZZ_MATERIALIZE_BYTES {
        let split_at = data.iter().position(|&b| b == 0).unwrap_or(data.len() / 2);
        let path_bytes = data.get(..split_at).unwrap_or_default();
        let content_bytes = data
            .get(split_at.saturating_add(1)..)
            .unwrap_or_default()
            .to_vec();
        let delta_path = String::from_utf8_lossy(path_bytes).into_owned();
        let deltas = [FileDelta {
            path: delta_path,
            op: FileDeltaOp::Upsert,
            content: content_bytes,
            mode: None,
        }];
        let _ = VirtualWorkspace::materialize(None, "", &diff_str, &deltas);
    }
});
