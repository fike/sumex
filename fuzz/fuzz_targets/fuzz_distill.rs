// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use sumex_core::DistillerKind;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let kind = match selector % 7 {
        0 => DistillerKind::Auto,
        1 => DistillerKind::Cargo,
        2 => DistillerKind::Tsc,
        3 => DistillerKind::Pytest,
        4 => DistillerKind::Go,
        5 => DistillerKind::Sarif,
        _ => DistillerKind::Generic,
    };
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
    });
});
