// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use sumex_core::DistillerKind;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let kind = match selector % 9 {
        0 => DistillerKind::Auto,
        1 => DistillerKind::Cargo,
        2 => DistillerKind::Tsc,
        3 => DistillerKind::Jest,
        4 => DistillerKind::Pytest,
        5 => DistillerKind::Go,
        6 => DistillerKind::Junit,
        7 => DistillerKind::Sarif,
        _ => DistillerKind::Generic,
    };
    let max_tokens = ((selector & 0x10) != 0).then_some(usize::from(selector) * 4);
    let (stdout, stderr) = rest.split_at(rest.len() / 2);
    let _ = sumex_distill::distill_output(&sumex_distill::DistillRequest {
        run_id: "fuzz-run",
        step_id: "fuzz-step",
        kind: &kind,
        raw_stdout: stdout,
        raw_stderr: stderr,
        raw_log_cas_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        workspace_root: None,
        max_diagnostics: 50,
        max_tokens,
    });
});
