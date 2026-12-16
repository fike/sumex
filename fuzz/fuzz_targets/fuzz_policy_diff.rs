// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use sumex_policy::{PolicyEngine, PolicyFileDelta};

fuzz_target!(|data: &[u8]| {
    let diff = String::from_utf8_lossy(data);
    let engine = PolicyEngine::default();
    let _ = engine.evaluate_patch(
        true,
        &[".sumex/pipeline.ts".to_string(), "src/lib.rs".to_string()],
        &diff,
        &[PolicyFileDelta::upsert("src/lib.rs", data.to_vec())],
    );
    let _ = engine.evaluate_patch(false, &["README.md".to_string()], &diff, &[]);
});
