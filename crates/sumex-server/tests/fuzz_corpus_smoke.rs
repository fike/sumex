// SPDX-License-Identifier: Apache-2.0

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use sumex_core::patch::{
    FileDelta, FileDeltaOp, OutputMatcher, VirtualWorkspace, contains_git_binary_patch,
    extract_touched_paths_from_diff,
};
use sumex_core::{AstLanguage, DistillerKind, public_api_hash};
use sumex_distill::{DistillRequest, distill_output};
use sumex_dsl::evaluate_pipeline_ts;
use sumex_policy::{PolicyEngine, PolicyFileDelta};
use sumex_runner::firecracker::{
    FramingMarkers, extract_outputs_from_tar_b64, parse_framed_output_with_outputs,
};

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus")
}

fn load_corpus(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = corpus_root().join(target);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("missing corpus dir {}: {e}", dir.display()))
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    assert!(
        !files.is_empty(),
        "expected non-empty seed corpus in {}",
        dir.display()
    );
    files
        .into_iter()
        .map(|p| {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("seed")
                .to_string();
            let bytes = match std::fs::read(&p) {
                Ok(b) => b,
                Err(e) => panic!("read seed file {}: {e}", p.display()),
            };
            (name, bytes)
        })
        .collect()
}

fn mutations(seed: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    out.push(seed.to_vec());

    let half = seed.len() / 2;
    out.push(seed.get(..half).unwrap_or_default().to_vec());

    let mut flipped = seed.to_vec();
    if let Some(first) = flipped.first_mut() {
        *first ^= 0x5a;
    }
    if let Some(last) = flipped.last_mut() {
        *last ^= 0xa5;
    }
    out.push(flipped);

    let mut bad_utf8 = vec![0xff, 0xfe, 0x00, 0x80];
    bad_utf8.extend_from_slice(seed.get(..seed.len().min(64)).unwrap_or_default());
    out.push(bad_utf8);

    out
}

#[test]
fn replay_dsl_eval_corpus_smoke() {
    for (name, bytes) in load_corpus("fuzz_dsl_eval") {
        for input in mutations(&bytes) {
            if let Ok(src) = std::str::from_utf8(&input) {
                let res = evaluate_pipeline_ts(src);
                if name == "01_valid.ts" && input == bytes {
                    assert!(res.is_ok(), "expected valid seed 01_valid.ts to evaluate");
                }
            }
        }
    }
}

#[test]
fn replay_policy_diff_corpus_smoke() {
    let engine = PolicyEngine::default();
    for (_name, bytes) in load_corpus("fuzz_policy_diff") {
        for input in mutations(&bytes) {
            let diff = String::from_utf8_lossy(&input);
            let ev1 = engine.evaluate_patch(
                true,
                &[".sumex/pipeline.ts".to_string(), "src/lib.rs".to_string()],
                &diff,
                &[PolicyFileDelta::upsert("src/lib.rs", input.clone())],
            );
            assert!(ev1.blast_radius_score.is_finite());
            let ev2 = engine.evaluate_patch(false, &["README.md".to_string()], &diff, &[]);
            assert!(ev2.blast_radius_score.is_finite());
        }
    }
}

#[test]
fn replay_ast_hash_corpus_smoke() {
    for (_name, bytes) in load_corpus("fuzz_ast_hash") {
        for input in mutations(&bytes) {
            let src = String::from_utf8_lossy(&input);
            for lang in AstLanguage::all().iter().copied() {
                let h = public_api_hash(lang, &src);
                let hex_part = h.strip_prefix("exact:").unwrap_or(&h);
                assert!(
                    hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()),
                    "unexpected public_api_hash format: {h}"
                );
            }
        }
    }
}

#[test]
fn replay_distill_corpus_smoke() {
    for (_name, bytes) in load_corpus("fuzz_distill") {
        for input in mutations(&bytes) {
            let (stdout, stderr) = input.split_at(input.len() / 2);
            for kind in [
                DistillerKind::Auto,
                DistillerKind::Cargo,
                DistillerKind::Tsc,
                DistillerKind::Jest,
                DistillerKind::Pytest,
                DistillerKind::Go,
                DistillerKind::Junit,
                DistillerKind::Sarif,
                DistillerKind::Generic,
            ] {
                let out = distill_output(&DistillRequest {
                    run_id: "fuzz-smoke",
                    step_id: "step",
                    kind: &kind,
                    raw_stdout: stdout,
                    raw_stderr: stderr,
                    raw_log_cas_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    workspace_root: None,
                    max_diagnostics: 50,
                    max_tokens: None,
                });
                assert!(out.diagnostics.len() <= 50);
            }
        }
    }
}

#[test]
fn replay_gha_yaml_corpus_smoke() {
    for (name, bytes) in load_corpus("fuzz_gha_yaml") {
        for input in mutations(&bytes) {
            if let Ok(src) = std::str::from_utf8(&input) {
                let res = sumex_cli::import_gha::convert_github_actions_yaml(src);
                if name == "01_valid.yml" && input == bytes {
                    let (ts, count) =
                        res.expect("expected valid seed 01_valid.yml to convert via import_gha");
                    assert!(count >= 1, "expected at least one imported step");
                    assert!(
                        evaluate_pipeline_ts(&ts).is_ok(),
                        "generated pipeline.ts from 01_valid.yml must evaluate cleanly: {ts}"
                    );
                }
            }
        }
    }
}

#[test]
fn replay_patch_apply_corpus_smoke() {
    for (name, bytes) in load_corpus("fuzz_patch_apply") {
        for input in mutations(&bytes) {
            let diff_str = String::from_utf8_lossy(&input);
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
            let is_binary = contains_git_binary_patch(&diff_str);
            let res = VirtualWorkspace::materialize(
                None,
                "",
                &diff_str,
                &[FileDelta {
                    path: "smoke.txt".to_string(),
                    op: FileDeltaOp::Upsert,
                    content: input.clone(),
                    mode: None,
                }],
            );
            if input == bytes {
                if name == "01_valid_add.diff" {
                    assert!(res.is_ok(), "expected valid add diff to materialize");
                } else if name == "03_git_binary.diff" {
                    assert!(is_binary, "expected 03_git_binary.diff detected as binary");
                    assert!(res.is_err(), "GIT binary patch must be rejected");
                } else if name == "02_traversal_escape.diff" {
                    assert!(res.is_err(), "traversal diff must be rejected");
                }
            }
        }
    }
}

#[test]
fn replay_firecracker_frame_corpus_smoke() {
    let markers = FramingMarkers::from_marker_tag("fuzz0000");
    let matcher = OutputMatcher::new(&["**/*".to_string()]).expect("valid output matcher");
    for (name, bytes) in load_corpus("fuzz_firecracker_frame") {
        for input in mutations(&bytes) {
            let no_outs = parse_framed_output_with_outputs(&input, &markers, false);
            let with_outs = parse_framed_output_with_outputs(&input, &markers, true);
            let dir = tempfile::tempdir().expect("tempdir");
            if let Ok(ref parsed) = with_outs
                && let Some(ref raw_b64) = parsed.outputs_b64
            {
                let _ = extract_outputs_from_tar_b64(raw_b64, dir.path(), &matcher);
            } else if input.len() <= 32 * 1024 {
                let _ = extract_outputs_from_tar_b64(&input, dir.path(), &matcher);
            }
            if input == bytes {
                if name == "01_valid_frame.txt" {
                    let parsed = no_outs.expect("valid frame should parse");
                    assert_eq!(parsed.exit_code, 0);
                } else if name == "02_outputs_frame.txt" {
                    let parsed = with_outs.expect("outputs frame should parse");
                    assert_eq!(parsed.exit_code, 0);
                    assert!(parsed.outputs_b64.is_some());
                } else if name == "03_truncated_corrupt.bin" {
                    assert!(no_outs.is_err());
                    assert!(with_outs.is_err());
                }
            }
        }
    }
}
