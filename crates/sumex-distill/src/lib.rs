// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

pub mod evals;

mod ansi;
mod budget;
mod cargo;
mod generic;
mod go;
mod jest;
mod junit;
mod pytest;
mod registry;
mod sarif;
mod snippet;
mod tsc;

pub use ansi::strip_ansi;
pub use budget::{apply_token_budget, apply_token_budget_to_reports, estimate_tokens};
pub use evals::{DistillError, EvalClient, EvalConfig, EvalVerdict, validate_eval_config};
pub use registry::{DiagnosticParser, DiagnosticParserRegistry, ParseOutcome, ParserInput};
pub use sarif::{is_sarif_payload, parse_sarif_json};

use budget::refresh_compression_stats;
use serde::{Deserialize, Serialize};
use snippet::cap_diagnostic_fields;
use std::path::Path;
use sumex_core::DistillerKind;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlakinessReport {
    pub verified_deterministic: bool,
    pub reexecutions: u8,
    pub flaky_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionStats {
    pub raw_bytes: usize,
    pub distilled_bytes: usize,
    pub compression_ratio: f64,
    pub estimated_tokens_saved: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstContext {
    pub enclosing_symbol: Option<String>,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistilledDiagnostic {
    pub id: String,
    pub severity: String,
    pub category: String,
    pub code: Option<String>,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub end_line: Option<usize>,
    pub symbol_signature: Option<String>,
    pub ast_context: Option<AstContext>,
    pub message: String,
    pub clean_stack_trace: Vec<String>,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistilledDiagnostics {
    pub schema_version: String,
    pub run_id: String,
    pub step_id: String,
    pub flakiness: FlakinessReport,
    pub compression: CompressionStats,
    pub raw_log_cas_hash: String,
    pub diagnostics: Vec<DistilledDiagnostic>,
    pub truncated_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
}

/// Maximum byte length of a distilled diagnostic `message`.
pub const MAX_DIAG_MESSAGE_BYTES: usize = 2048;
/// Maximum byte length of a distilled diagnostic `hint`.
pub const MAX_DIAG_HINT_BYTES: usize = 2048;
/// Maximum byte length of a distilled `AstContext.snippet`.
pub const MAX_DIAG_SNIPPET_BYTES: usize = 2048;
/// Maximum byte length of a distilled `symbol_signature` or `AstContext.enclosing_symbol`.
pub const MAX_DIAG_SYMBOL_BYTES: usize = 512;
/// Maximum byte length of each frame in `clean_stack_trace`.
pub const MAX_DIAG_STACK_FRAME_BYTES: usize = 512;
/// Request parameters for distilling raw step output into structured diagnostics.
#[derive(Debug, Clone, Copy)]
pub struct DistillRequest<'a> {
    pub run_id: &'a str,
    pub step_id: &'a str,
    pub kind: &'a DistillerKind,
    pub raw_stdout: &'a [u8],
    pub raw_stderr: &'a [u8],
    pub raw_log_cas_hash: &'a str,
    pub workspace_root: Option<&'a Path>,
    pub max_diagnostics: usize,
    pub max_tokens: Option<usize>,
}

/// Distills raw stdout/stderr into compact, structured LLM-ready JSON diagnostics
/// using the built-in [`DiagnosticParserRegistry`].
pub fn distill_output(req: &DistillRequest<'_>) -> DistilledDiagnostics {
    distill_output_with_registry(req, DiagnosticParserRegistry::builtin())
}

/// Distills raw stdout/stderr using a caller-supplied [`DiagnosticParserRegistry`].
pub fn distill_output_with_registry(
    req: &DistillRequest<'_>,
    registry: &DiagnosticParserRegistry,
) -> DistilledDiagnostics {
    let DistillRequest {
        run_id,
        step_id,
        kind,
        raw_stdout,
        raw_stderr,
        raw_log_cas_hash,
        workspace_root,
        max_diagnostics,
        max_tokens,
    } = *req;
    let raw_bytes = raw_stdout.len() + raw_stderr.len();
    let stdout_str = strip_ansi(&String::from_utf8_lossy(raw_stdout));
    let stderr_str = strip_ansi(&String::from_utf8_lossy(raw_stderr));
    let combined = if stderr_str.is_empty() {
        stdout_str.clone()
    } else if stdout_str.is_empty() {
        stderr_str.clone()
    } else {
        format!("{stdout_str}\n{stderr_str}")
    };

    let input = ParserInput {
        stdout: &stdout_str,
        stderr: &stderr_str,
        combined: &combined,
        workspace_root,
    };
    let outcome = registry.parse_for_kind_with_limit(kind, &input, max_diagnostics);
    let mut all_diags = outcome.diagnostics;

    if !outcome.suppress_tail_fallback && all_diags.is_empty() && !combined.trim().is_empty() {
        let tail: Vec<&str> = combined
            .lines()
            .filter(|l| !l.trim().is_empty())
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        all_diags.push(DistilledDiagnostic {
            id: "diag_1".to_string(),
            severity: "error".to_string(),
            category: "runtime_error".to_string(),
            code: None,
            file: None,
            line: None,
            column: None,
            end_line: None,
            symbol_signature: None,
            ast_context: None,
            message: tail.join(" | "),
            clean_stack_trace: vec![],
            hint: None,
        });
    }

    let truncated_count = all_diags.len().saturating_sub(max_diagnostics);
    all_diags.truncate(max_diagnostics);
    for diag in &mut all_diags {
        cap_diagnostic_fields(diag);
    }

    let mut report = DistilledDiagnostics {
        schema_version: "1.0".to_string(),
        run_id: run_id.to_string(),
        step_id: step_id.to_string(),
        flakiness: FlakinessReport {
            verified_deterministic: true,
            reexecutions: 0,
            flaky_detected: false,
        },
        compression: CompressionStats {
            raw_bytes,
            distilled_bytes: 0,
            compression_ratio: 0.0,
            estimated_tokens_saved: 0,
        },
        raw_log_cas_hash: raw_log_cas_hash.to_string(),
        diagnostics: all_diags,
        truncated_count,
        workdir: None,
    };

    refresh_compression_stats(&mut report);
    if let Some(budget) = max_tokens {
        apply_token_budget(&mut report, budget);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::sarif::*;
    use super::snippet::extract_snippet;
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn distills_noisy_rustc_log_with_high_compression() {
        let mut noisy = String::new();
        for i in 0..200 {
            noisy.push_str(&format!(
                "   Compiling dep-crate-{i} v0.1.0 (/cargo/registry)\n"
            ));
        }
        noisy.push_str(
            "error[E0308]: mismatched types\n  --> src/lib.rs:42:10\n   |\n42 |     \"bad\"\n   |     ^^^^^ expected `u32`, found `&str`\n",
        );

        let report = distill_output(&DistillRequest {
            run_id: "run_1",
            step_id: "check",
            kind: &DistillerKind::Auto,
            raw_stdout: b"",
            raw_stderr: noisy.as_bytes(),
            raw_log_cas_hash: "sha256:abc",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].code.as_deref(), Some("E0308"));
        assert_eq!(report.diagnostics[0].file.as_deref(), Some("src/lib.rs"));
        assert_eq!(report.diagnostics[0].line, Some(42));
        assert!(report.compression.compression_ratio > 0.80);
    }

    #[test]
    fn distills_cargo_json_with_snippet_and_generic_fallback() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/main.rs"),
            "pub fn run() -> u32 {\n    \"wrong\"\n}\n",
        )
        .unwrap();

        let cargo_json = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "mismatched types",
                "code": { "code": "E0308" },
                "spans": [{
                    "file_name": "src/main.rs",
                    "line_start": 2,
                    "column_start": 5,
                    "line_end": 2,
                    "is_primary": true
                }],
                "children": [{ "level": "help", "message": "return a u32" }]
            }
        })
        .to_string();

        let report = distill_output(&DistillRequest {
            run_id: "run_c",
            step_id: "check",
            kind: &DistillerKind::Cargo,
            raw_stdout: cargo_json.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:111",
            workspace_root: Some(dir.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].code.as_deref(), Some("E0308"));
        assert_eq!(report.diagnostics[0].hint.as_deref(), Some("return a u32"));
        assert!(report.diagnostics[0].ast_context.is_some());

        let generic_rep = distill_output(&DistillRequest {
            run_id: "run_g",
            step_id: "lint",
            kind: &DistillerKind::Generic,
            raw_stdout: b"app/index.py:10:4: error: undefined name 'foo'\n",
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:222",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(generic_rep.diagnostics.len(), 1);
        assert_eq!(
            generic_rep.diagnostics[0].file.as_deref(),
            Some("app/index.py")
        );
        assert_eq!(generic_rep.diagnostics[0].line, Some(10));

        let fallback = distill_output(&DistillRequest {
            run_id: "run_f",
            step_id: "run",
            kind: &DistillerKind::Generic,
            raw_stdout: b"",
            raw_stderr: b"fatal: unexpected crash\n",
            raw_log_cas_hash: "sha256:333",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(fallback.diagnostics.len(), 1);
        assert!(fallback.diagnostics[0].message.contains("unexpected crash"));
    }

    #[test]
    fn distills_tsc_type_error() {
        let raw =
            "src/app.ts(14,7): error TS2322: Type 'string' is not assignable to type 'number'.\n";
        let report = distill_output(&DistillRequest {
            run_id: "run_2",
            step_id: "typecheck",
            kind: &DistillerKind::Tsc,
            raw_stdout: raw.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:def",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].code.as_deref(), Some("TS2322"));
        assert_eq!(report.diagnostics[0].file.as_deref(), Some("src/app.ts"));
        assert_eq!(report.diagnostics[0].line, Some(14));
    }

    #[test]
    fn distills_pytest_ruff_and_go_failures_with_polyglot_context() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("tests")).unwrap();
        std::fs::create_dir_all(dir.path().join("pkg")).unwrap();
        std::fs::write(
            dir.path().join("tests/test_math.py"),
            "def test_add():\n    total = 2 + 2\n    assert total == 5\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pkg/calc_test.go"),
            "package pkg\n\nfunc TestCalc(t *testing.T) {\n    t.Fatalf(\"bad sum\")\n}\n",
        )
        .unwrap();

        let mut noisy_py =
            "============================= test session starts ==============================\n"
                .to_string();
        for i in 0..40 {
            noisy_py.push_str(&format!("tests/test_ok_{i}.py::test_pass PASSED [  5%]\n"));
        }
        noisy_py.push_str(
            "___________________________________ test_add ___________________________________\n\
             >       assert total == 5\n\
             E       AssertionError: assert 4 == 5\n\
             tests/test_math.py:3: AssertionError\n\
             pkg/unused.py:1:8: F401 'sys' imported but unused\n",
        );

        let py_rep = distill_output(&DistillRequest {
            run_id: "run_py",
            step_id: "pytest",
            kind: &DistillerKind::Pytest,
            raw_stdout: noisy_py.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:py",
            workspace_root: Some(dir.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(py_rep.diagnostics.len(), 2);
        assert_eq!(
            py_rep.diagnostics[0].file.as_deref(),
            Some("tests/test_math.py")
        );
        assert_eq!(py_rep.diagnostics[0].line, Some(3));
        assert_eq!(
            py_rep.diagnostics[0].code.as_deref(),
            Some("AssertionError")
        );
        assert!(py_rep.diagnostics[0].message.contains("assert 4 == 5"));
        assert_eq!(
            py_rep.diagnostics[0].symbol_signature.as_deref(),
            Some("def test_add()")
        );
        assert_eq!(py_rep.diagnostics[1].code.as_deref(), Some("F401"));
        assert!(py_rep.compression.compression_ratio > 0.5);

        let go_log = "=== RUN   TestPass\n--- PASS: TestPass (0.00s)\n\
                      === RUN   TestCalc\n    calc_test.go:4: expected 5, got 4\n\
                      --- FAIL: TestCalc (0.01s)\n\
                      pkg/calc_test.go:4:10: undefined: helperFn\n";
        let go_rep = distill_output(&DistillRequest {
            run_id: "run_go",
            step_id: "gate",
            kind: &DistillerKind::Go,
            raw_stdout: go_log.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:go",
            workspace_root: Some(dir.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(go_rep.diagnostics.len(), 2);
        assert_eq!(go_rep.diagnostics[0].category, "test_failure");
        assert_eq!(
            go_rep.diagnostics[0].symbol_signature.as_deref(),
            Some("TestCalc")
        );
        assert_eq!(
            go_rep.diagnostics[1].file.as_deref(),
            Some("pkg/calc_test.go")
        );
        assert_eq!(go_rep.diagnostics[1].column, Some(10));
        assert!(go_rep.diagnostics[1].ast_context.is_some());

        // Auto distiller detects Go without explicit distiller override
        let auto_go = distill_output(&DistillRequest {
            run_id: "run_auto_go",
            step_id: "go",
            kind: &DistillerKind::Auto,
            raw_stdout: b"pkg/main.go:9:2: syntax error: unexpected newline\n",
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:ago",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(auto_go.diagnostics.len(), 1);
        assert_eq!(auto_go.diagnostics[0].category, "compile_error");
    }

    #[test]
    fn extract_snippet_enforces_workspace_containment_and_size_limit() {
        let outer = tempfile::tempdir().unwrap();
        let ws = outer.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();

        let outside_file = outer.path().join("outside_secret.txt");
        std::fs::write(&outside_file, "SECRET_TOKEN_LINE_1\n").unwrap();

        // Valid relative file containing `..` in filename must succeed.
        std::fs::write(
            ws.join("src/range..test.rs"),
            "pub fn ok() -> u32 {\n    7\n}\n",
        )
        .unwrap();
        let ok_ctx = extract_snippet(Some(&ws), Some("src/range..test.rs"), Some(2))
            .expect("valid filename containing `..` should be allowed");
        assert!(ok_ctx.snippet.contains("7"));
        assert_eq!(
            ok_ctx.enclosing_symbol.as_deref(),
            Some("pub fn ok() -> u32")
        );

        // Valid `./` CurDir prefix must succeed.
        assert!(extract_snippet(Some(&ws), Some("./src/range..test.rs"), Some(1)).is_some());

        // Reject empty, NUL byte, absolute path, and parent traversal.
        assert!(extract_snippet(Some(&ws), Some(""), Some(1)).is_none());
        assert!(extract_snippet(Some(&ws), Some("src/range..test.rs\0"), Some(1)).is_none());
        assert!(extract_snippet(Some(&ws), Some("/proc/self/environ"), Some(1)).is_none());
        assert!(
            extract_snippet(Some(&ws), Some(&outside_file.to_string_lossy()), Some(1)).is_none()
        );
        assert!(extract_snippet(Some(&ws), Some("../outside_secret.txt"), Some(1)).is_none());
        assert!(extract_snippet(Some(&ws), Some("../../../../etc/passwd"), Some(1)).is_none());

        // Reject workspace symlink pointing outside `root`.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_file, ws.join("src/leak_link.rs")).unwrap();
            assert!(extract_snippet(Some(&ws), Some("src/leak_link.rs"), Some(1)).is_none());

            // Also verify via full `distill_output` call.
            let cargo_json = serde_json::json!({
                "reason": "compiler-message",
                "message": {
                    "level": "error",
                    "message": "bad",
                    "spans": [{
                        "file_name": "src/leak_link.rs",
                        "line_start": 1,
                        "column_start": 1,
                        "line_end": 1,
                        "is_primary": true
                    }]
                }
            })
            .to_string();
            let rep = distill_output(&DistillRequest {
                run_id: "run_leak",
                step_id: "check",
                kind: &DistillerKind::Cargo,
                raw_stdout: cargo_json.as_bytes(),
                raw_stderr: b"",
                raw_log_cas_hash: "sha256:000",
                workspace_root: Some(&ws),
                max_diagnostics: 10,
                max_tokens: None,
            });
            assert_eq!(rep.diagnostics.len(), 1);
            assert!(rep.diagnostics[0].ast_context.is_none());
        }

        // Reject oversized file (> 2 MiB) while allowing exact 2 MiB boundary.
        let exact_limit = "a\n".repeat(1024 * 1024); // 2 * 1024 * 1024 bytes
        std::fs::write(ws.join("src/exact_2mb.rs"), &exact_limit).unwrap();
        assert!(extract_snippet(Some(&ws), Some("src/exact_2mb.rs"), Some(1)).is_some());

        let over_limit = format!("{exact_limit}x");
        std::fs::write(ws.join("src/over_2mb.rs"), &over_limit).unwrap();
        assert!(extract_snippet(Some(&ws), Some("src/over_2mb.rs"), Some(1)).is_none());
    }

    #[test]
    fn rustc_utf8_boundary_block_scoping_and_cargo_json_noise_filter() {
        // 1. Multi-byte UTF-8 straddling the 300-byte slice boundary must not panic.
        let padding = "x".repeat(298);
        let log_utf8 =
            format!("error[E0308]: mismatched types\n{padding}🦀\n  --> src/lib.rs:10:5\n");
        let rep_utf8 = distill_output(&DistillRequest {
            run_id: "run_utf8",
            step_id: "check",
            kind: &DistillerKind::Cargo,
            raw_stdout: b"",
            raw_stderr: log_utf8.as_bytes(),
            raw_log_cas_hash: "sha256:u",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep_utf8.diagnostics.len(), 1);
        assert_eq!(rep_utf8.diagnostics[0].code.as_deref(), Some("E0308"));
        assert_eq!(rep_utf8.diagnostics[0].file, None);

        // 2. Error without location must NOT steal `-->` from the next error/warning block.
        let log_scoped = "\
error: linker `cc` failed\n\
warning: unused variable\n\
  --> src/warn.rs:3:9\n\
error[E0425]: cannot find value `x`\n\
  --> src/main.rs:12:5\n";
        let rep_scoped = distill_output(&DistillRequest {
            run_id: "run_scoped",
            step_id: "check",
            kind: &DistillerKind::Cargo,
            raw_stdout: b"",
            raw_stderr: log_scoped.as_bytes(),
            raw_log_cas_hash: "sha256:s",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep_scoped.diagnostics.len(), 2);
        assert_eq!(rep_scoped.diagnostics[0].file, None);
        assert_eq!(rep_scoped.diagnostics[0].line, None);
        assert_eq!(
            rep_scoped.diagnostics[1].file.as_deref(),
            Some("src/main.rs")
        );
        assert_eq!(rep_scoped.diagnostics[1].line, Some(12));

        // 3. `parse_cargo_json` filters `"aborting due to"` and `"could not compile"` noise.
        let real_msg = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "cannot find value `foo`",
                "code": { "code": "E0425" },
                "spans": [{
                    "file_name": "src/lib.rs",
                    "line_start": 5,
                    "column_start": 10,
                    "line_end": 5,
                    "is_primary": true
                }]
            }
        });
        let abort_msg = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "aborting due to 1 previous error",
                "code": null,
                "spans": []
            }
        });
        let compile_msg = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "could not compile `demo` (lib) due to 1 previous error",
                "code": null,
                "spans": []
            }
        });
        let json_stream = format!("{real_msg}\n{abort_msg}\n{compile_msg}\n");
        let rep_json = distill_output(&DistillRequest {
            run_id: "run_json_noise",
            step_id: "check",
            kind: &DistillerKind::Cargo,
            raw_stdout: json_stream.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:jn",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep_json.diagnostics.len(), 1);
        assert_eq!(rep_json.diagnostics[0].code.as_deref(), Some("E0425"));
    }

    #[test]
    fn auto_distiller_does_not_let_generic_error_hijack_tsc_pytest_or_go() {
        let tsc_with_wrapper = "\
src/app.ts:14:7 - error TS2322: Type 'string' is not assignable to type 'number'.\n\
error: Command failed with exit code 2\n";
        let rep_tsc = distill_output(&DistillRequest {
            run_id: "run_auto_tsc",
            step_id: "typecheck",
            kind: &DistillerKind::Auto,
            raw_stdout: tsc_with_wrapper.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:atsc",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep_tsc.diagnostics.len(), 1);
        assert_eq!(rep_tsc.diagnostics[0].code.as_deref(), Some("TS2322"));
        assert_eq!(rep_tsc.diagnostics[0].file.as_deref(), Some("src/app.ts"));
        assert_eq!(rep_tsc.diagnostics[0].line, Some(14));
        assert_eq!(rep_tsc.diagnostics[0].column, Some(7));

        let pytest_with_wrapper = "\
tests/test_app.py:8: AssertionError: bad value\n\
error: Command failed with exit code 1\n";
        let rep_py = distill_output(&DistillRequest {
            run_id: "run_auto_py",
            step_id: "test",
            kind: &DistillerKind::Auto,
            raw_stdout: pytest_with_wrapper.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:apy",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep_py.diagnostics.len(), 1);
        assert_eq!(
            rep_py.diagnostics[0].file.as_deref(),
            Some("tests/test_app.py")
        );
        assert_eq!(
            rep_py.diagnostics[0].code.as_deref(),
            Some("AssertionError")
        );

        let go_with_wrapper = "\
pkg/main.go:12:4: undefined: missingSym\n\
error: Command failed with exit code 2\n";
        let rep_go = distill_output(&DistillRequest {
            run_id: "run_auto_go2",
            step_id: "build",
            kind: &DistillerKind::Auto,
            raw_stdout: go_with_wrapper.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:ago2",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep_go.diagnostics.len(), 1);
        assert_eq!(rep_go.diagnostics[0].file.as_deref(), Some("pkg/main.go"));
        assert_eq!(rep_go.diagnostics[0].category, "compile_error");
    }

    #[test]
    fn pytest_traceback_warnings_and_mypy_without_column() {
        let log = concat!(
            "Traceback (most recent call last):\n",
            "  File \"app/main.py\", line 10, in run\n",
            "    result = compute(x, y)\n",
            "             ^^^^^^^^^^^^^\n",
            "  File \"app/calc.py\", line 42, in compute\n",
            "    return x / y\n",
            "           ~~^~~\n",
            "ZeroDivisionError: division by zero\n",
            "tests/test_warn.py:5: DeprecationWarning: old api\n",
            "tests/test_warn.py:7: UserWarning: minor notice\n",
            "src/typed.py:19: error: Incompatible return value type (got \"str\", expected \"int\")  [return-value]\n",
        );

        let rep = distill_output(&DistillRequest {
            run_id: "run_py_fixes",
            step_id: "python",
            kind: &DistillerKind::Pytest,
            raw_stdout: log.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:pyf",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        // Should NOT contain DeprecationWarning or UserWarning, nor echoed source / `~~^~~`.
        assert!(
            !rep.diagnostics
                .iter()
                .any(|d| d.code.as_deref() == Some("DeprecationWarning")
                    || d.code.as_deref() == Some("UserWarning")),
            "warnings must not be emitted as test_failure: {:?}",
            rep.diagnostics
        );
        let tb_diags: Vec<_> = rep
            .diagnostics
            .iter()
            .filter(|d| d.category == "runtime_error")
            .collect();
        assert!(!tb_diags.is_empty());
        for d in &tb_diags {
            assert_eq!(d.message, "ZeroDivisionError: division by zero");
        }
        assert!(
            tb_diags
                .iter()
                .any(|d| d.file.as_deref() == Some("app/calc.py") && d.line == Some(42))
        );

        let mypy_diag = rep
            .diagnostics
            .iter()
            .find(|d| d.file.as_deref() == Some("src/typed.py"))
            .expect("mypy error without column should be parsed");
        assert_eq!(mypy_diag.line, Some(19));
        assert_eq!(mypy_diag.column, None);
        assert_eq!(mypy_diag.category, "lint_error");
        assert!(mypy_diag.message.contains("Incompatible return value type"));
    }

    #[test]
    fn go_ignores_passing_test_logs_and_clears_current_test_on_compile_error() {
        let log = "\
=== RUN   TestPass\n\
    pass_test.go:10: t.Log diagnostic from passing test\n\
    pass_test.go:11: t.Logf value=42\n\
--- PASS: TestPass (0.00s)\n\
=== RUN   TestFail\n\
    fail_test.go:22: expected true, got false\n\
--- FAIL: TestFail (0.01s)\n\
pkg/calc_test.go:4:10: undefined: helperFn\n\
pkg/other.go:7:3: syntax error\n";

        let rep = distill_output(&DistillRequest {
            run_id: "run_go_fixes",
            step_id: "go-test",
            kind: &DistillerKind::Go,
            raw_stdout: log.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:gof",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep.diagnostics.len(), 3, "got: {:?}", rep.diagnostics);
        assert_eq!(rep.diagnostics[0].file.as_deref(), Some("fail_test.go"));
        assert_eq!(rep.diagnostics[0].category, "test_failure");
        assert_eq!(
            rep.diagnostics[0].symbol_signature.as_deref(),
            Some("TestFail")
        );

        assert_eq!(rep.diagnostics[1].file.as_deref(), Some("pkg/calc_test.go"));
        assert_eq!(rep.diagnostics[1].category, "compile_error");
        assert_eq!(rep.diagnostics[1].symbol_signature, None);

        assert_eq!(rep.diagnostics[2].file.as_deref(), Some("pkg/other.go"));
        assert_eq!(rep.diagnostics[2].category, "compile_error");
        assert_eq!(rep.diagnostics[2].symbol_signature, None);
    }

    #[test]
    fn tsc_pretty_and_truncated_traceback_and_parallel_go_edge_cases() {
        let tsc_mixed = concat!(
            "src/a.ts(10,2): error TS1005: ';' expected.\n",
            "src/b.ts:22:15 - error TS2345: Argument of type 'number' is not assignable.\n",
        );
        let tsc_rep = distill_output(&DistillRequest {
            run_id: "run_tsc_mix",
            step_id: "tsc",
            kind: &DistillerKind::Tsc,
            raw_stdout: tsc_mixed.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:tm",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(tsc_rep.diagnostics.len(), 2);
        assert_eq!(tsc_rep.diagnostics[0].code.as_deref(), Some("TS1005"));
        assert_eq!(tsc_rep.diagnostics[0].file.as_deref(), Some("src/a.ts"));
        assert_eq!(tsc_rep.diagnostics[1].code.as_deref(), Some("TS2345"));
        assert_eq!(tsc_rep.diagnostics[1].file.as_deref(), Some("src/b.ts"));
        assert_eq!(tsc_rep.diagnostics[1].line, Some(22));
        assert_eq!(tsc_rep.diagnostics[1].column, Some(15));

        // Truncated Python traceback with `~~^~~` must NOT return `~~^~~` as message.
        let truncated_tb = concat!(
            "Traceback (most recent call last):\n",
            "  File \"app/trunc.py\", line 7, in f\n",
            "    x = a + b\n",
            "        ~~^~~\n",
        );
        let tb_rep = distill_output(&DistillRequest {
            run_id: "run_trunc",
            step_id: "pytest",
            kind: &DistillerKind::Pytest,
            raw_stdout: truncated_tb.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:tr",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(tb_rep.diagnostics.len(), 1);
        assert_eq!(tb_rep.diagnostics[0].message, "Traceback failure");

        // Go parallel subtests (`PAUSE`/`CONT`) discard passing logs and keep sequential diag IDs.
        let go_parallel = concat!(
            "=== RUN   TestA\n",
            "=== PAUSE TestA\n",
            "=== RUN   TestB\n",
            "=== PAUSE TestB\n",
            "=== CONT  TestA\n",
            "    a_test.go:11: t.Log passing trace\n",
            "--- PASS: TestA (0.00s)\n",
            "=== CONT  TestB\n",
            "    b_test.go:25: expected 10\n",
            "--- FAIL: TestB (0.01s)\n",
        );
        let go_rep = distill_output(&DistillRequest {
            run_id: "run_go_par",
            step_id: "go",
            kind: &DistillerKind::Go,
            raw_stdout: go_parallel.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:gp",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(go_rep.diagnostics.len(), 1);
        assert_eq!(go_rep.diagnostics[0].id, "diag_1");
        assert_eq!(go_rep.diagnostics[0].file.as_deref(), Some("b_test.go"));
        assert_eq!(
            go_rep.diagnostics[0].symbol_signature.as_deref(),
            Some("TestB")
        );
    }

    #[test]
    fn strip_ansi_removes_osc8_private_csi_and_colon_sgr() {
        let raw = "\x1b[?25l\x1b[38:2:255:0:0m\x1b]8;;https://example.com\x07\
            src/app.ts:14:7 - error TS2322: bad\x1b]8;;\x1b\\\x1b[0m\x1b[?25h\n";
        let clean = strip_ansi(raw);
        assert_eq!(clean, "src/app.ts:14:7 - error TS2322: bad\n");

        let rep = distill_output(&DistillRequest {
            run_id: "run_ansi",
            step_id: "typecheck",
            kind: &DistillerKind::Auto,
            raw_stdout: raw.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:ansi",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep.diagnostics.len(), 1);
        assert_eq!(rep.diagnostics[0].code.as_deref(), Some("TS2322"));
    }

    #[test]
    fn distills_sarif_2_1_0_with_remediation_security_metadata_and_file_uris() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/my file.rs"),
            "pub fn query(input: &str) {\n    run_sql(\n        input,\n    );\n}\n",
        )
        .unwrap();

        let ws_uri_base = format!(
            "file://{}/",
            dir.path().to_string_lossy().trim_end_matches('/')
        );
        let sarif = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "uirapia",
                        "rules": [
                            {
                                "id": "UIR-001",
                                "defaultConfiguration": { "level": "warning" },
                                "help": { "text": "Use parameterized SQL queries." },
                                "properties": {
                                    "tags": ["security", "external/cwe/cwe-89"],
                                    "security-severity": "9.8"
                                }
                            },
                            {
                                "id": "UIR-002",
                                "help": { "markdown": "Escape **HTML** output." }
                            },
                            {
                                "id": "UIR-003",
                                "shortDescription": { "text": "Informational finding" }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "UIR-002",
                        "level": "note",
                        "message": { "text": "Potential XSS sink" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": format!(
                                        "file://localhost{}/src/web.rs",
                                        dir.path().to_string_lossy().trim_end_matches('/')
                                    )
                                },
                                "region": {
                                    "startLine": 12,
                                    "startColumn": 3,
                                    "snippet": { "text": "render(raw_html)" }
                                }
                            }
                        }],
                        "taxa": [{ "id": "CWE-79", "toolComponent": { "name": "CWE" } }]
                    },
                    {
                        "ruleId": "UIR-003",
                        "kind": "informational",
                        "message": { "text": "Third-party notice" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "./src/notice.rs" },
                                "region": { "startLine": 7 }
                            }
                        }]
                    },
                    {
                        "ruleId": "UIR-003",
                        "level": "none",
                        "message": { "text": "Explicit none level" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": format!("{ws_uri_base}src/none_level.rs") },
                                "region": { "startLine": 9 }
                            }
                        }]
                    },
                    {
                        "ruleId": "UIR-001",
                        "level": "error",
                        "message": { "text": "Unsanitized SQL input" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": format!("{ws_uri_base}src/my%20file.rs") },
                                "region": { "startLine": 2, "startColumn": 5, "endLine": 3 }
                            },
                            "logicalLocations": [{
                                "fullyQualifiedName": "crate::db::query",
                                "kind": "function"
                            }]
                        }],
                        "properties": {
                            "reachability": "reachable",
                            "epss": 0.942,
                            "kev": true
                        }
                    },
                    {
                        "ruleId": "UIR-002",
                        "level": "warning",
                        "message": { "text": "Suppressed finding" },
                        "suppressions": [{ "kind": "inSource", "status": "accepted" }],
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/suppressed.rs" },
                                "region": { "startLine": 1 }
                            }
                        }]
                    },
                    {
                        "ruleId": "UIR-002",
                        "kind": "pass",
                        "message": { "text": "Passed check" }
                    },
                    {
                        "ruleId": "UIR-002",
                        "level": "warning",
                        "message": { "text": "Rejected suppression stays" },
                        "suppressions": [{ "kind": "inSource", "status": "rejected" }],
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/kept.rs" },
                                "region": { "startLine": 4 }
                            }
                        }]
                    }
                ]
            }]
        })
        .to_string();

        let direct = parse_sarif_json(&sarif);
        assert_eq!(direct.len(), 5);

        let with_banner = format!("\x1b[33mScanning workspace...\x1b[0m\n{sarif}\nScan done.\n");
        assert!(is_sarif_payload(with_banner.as_bytes(), b""));

        let rep = distill_output(&DistillRequest {
            run_id: "run_sarif",
            step_id: "sast",
            kind: &DistillerKind::Auto,
            raw_stdout: with_banner.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:sarif",
            workspace_root: Some(dir.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep.workdir, None);
        let serialized = serde_json::to_string(&rep).unwrap();
        assert!(!serialized.contains("\"workdir\""));
        assert_eq!(rep.diagnostics.len(), 5);

        // Highest severity (`error`) is sorted first.
        let d0 = &rep.diagnostics[0];
        assert_eq!(d0.code.as_deref(), Some("UIR-001"));
        assert_eq!(d0.severity, "error");
        assert_eq!(d0.category, "security");
        assert_eq!(d0.file.as_deref(), Some("src/my file.rs"));
        assert_eq!(d0.line, Some(2));
        assert_eq!(d0.column, Some(5));
        assert_eq!(d0.end_line, Some(3));
        assert_eq!(d0.symbol_signature.as_deref(), Some("crate::db::query"));
        assert!(
            d0.ast_context
                .as_ref()
                .is_some_and(|ctx| ctx.snippet.contains("run_sql"))
        );
        let hint0 = d0.hint.as_deref().unwrap();
        assert!(hint0.contains("Use parameterized SQL queries."));
        assert!(hint0.contains("CWE-89"));
        assert!(hint0.contains("reachability: reachable"));
        assert!(hint0.contains("EPSS: 0.942"));
        assert!(hint0.contains("KEV"));

        // Rejected-suppression warning precedes notices.
        assert_eq!(rep.diagnostics[1].severity, "warning");
        assert_eq!(rep.diagnostics[1].file.as_deref(), Some("src/kept.rs"));

        // `note` and `none` map to `notice`, preserving SARIF snippet and CWE-79.
        let d2 = &rep.diagnostics[2];
        assert_eq!(d2.severity, "notice");
        assert_eq!(d2.file.as_deref(), Some("src/web.rs"));
        assert_eq!(
            d2.ast_context.as_ref().map(|c| c.snippet.as_str()),
            Some("render(raw_html)")
        );
        assert!(
            d2.hint
                .as_deref()
                .unwrap()
                .contains("Escape **HTML** output.")
        );
        assert!(d2.hint.as_deref().unwrap().contains("CWE-79"));

        assert_eq!(rep.diagnostics[3].severity, "notice");
        assert_eq!(rep.diagnostics[3].file.as_deref(), Some("src/notice.rs"));
        assert_eq!(rep.diagnostics[4].severity, "notice");
        assert_eq!(
            rep.diagnostics[4].file.as_deref(),
            Some("src/none_level.rs")
        );
    }

    #[test]
    fn sarif_handles_empty_results_and_rejects_unsafe_uris() {
        let empty_sarif =
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"uirapia"}},"results":[]}]}"#;
        assert!(is_sarif_payload(empty_sarif.as_bytes(), b""));
        for kind in [&DistillerKind::Sarif, &DistillerKind::Auto] {
            let rep = distill_output(&DistillRequest {
                run_id: "run_clean",
                step_id: "sast",
                kind,
                raw_stdout: empty_sarif.as_bytes(),
                raw_stderr: b"",
                raw_log_cas_hash: "sha256:empty",
                workspace_root: None,
                max_diagnostics: 10,
                max_tokens: None,
            });
            assert!(
                rep.diagnostics.is_empty(),
                "clean SARIF must not emit fallback error for {kind:?}: {:?}",
                rep.diagnostics
            );
        }

        // Non-SARIF crash text under DistillerKind::Sarif falls back to runtime error.
        let crash = distill_output(&DistillRequest {
            run_id: "run_crash",
            step_id: "sast",
            kind: &DistillerKind::Sarif,
            raw_stdout: b"",
            raw_stderr: b"fatal: scanner crashed\n",
            raw_log_cas_hash: "sha256:crash",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(crash.diagnostics.len(), 1);
        assert_eq!(crash.diagnostics[0].category, "runtime_error");

        // Unsafe / traversal / absolute / non-file URIs must be sanitized to file: None.
        let unsafe_uris = [
            "../outside.rs",
            "src/%2e%2e/secret.rs",
            "file:///../secret.rs",
            "file:///tmp/ws/../../etc/passwd",
            "file:///etc/passwd",
            "file://localhost/etc/passwd",
            "file:///src/outside.rs",
            "src/bad%00.rs",
            "/etc/passwd",
            "file:///C:/Windows/win.ini",
            "https://example.com/a.rs",
        ];
        let results: Vec<serde_json::Value> = unsafe_uris
            .iter()
            .enumerate()
            .map(|(i, uri)| {
                serde_json::json!({
                    "ruleId": format!("BAD-{i}"),
                    "level": "error",
                    "message": { "text": format!("bad path {uri}") },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri },
                            "region": { "startLine": 1 }
                        }
                    }]
                })
            })
            .collect();
        let bad_sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{ "tool": { "driver": { "name": "test" } }, "results": results }]
        })
        .to_string();
        let ws = tempfile::tempdir().unwrap();
        let bad_rep = distill_output(&DistillRequest {
            run_id: "run_bad_uri",
            step_id: "sast",
            kind: &DistillerKind::Sarif,
            raw_stdout: bad_sarif.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:baduri",
            workspace_root: Some(ws.path()),
            max_diagnostics: 20,
            max_tokens: None,
        });
        assert_eq!(bad_rep.diagnostics.len(), unsafe_uris.len());
        for d in &bad_rep.diagnostics {
            assert_eq!(d.file, None, "unsafe URI leaked as file: {:?}", d);
        }

        // Normal compiler/test log is NOT detected as SARIF payload.
        assert!(!is_sarif_payload(
            b"running 3 tests\nversion 2.1.0 runs ok\n",
            b""
        ));

        // Extension rules, messageStrings interpolation, originalUriBaseIds, and codeFlows.
        let ext_sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": { "name": "scanner" },
                    "extensions": [{
                        "name": "sec-pack",
                        "rules": [{
                            "id": "EXT-101",
                            "defaultConfiguration": { "level": "warning" },
                            "messageStrings": {
                                "default": { "text": "Tainted flow from {0} to {1}" }
                            },
                            "relationships": [{
                                "target": { "id": "CWE-22", "toolComponent": { "name": "CWE" } }
                            }],
                            "helpUri": "https://example.test/rules/EXT-101"
                        }]
                    }]
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": { "uri": "file:///custom/workspace/" }
                },
                "results": [{
                    "rule": { "index": 0, "toolComponent": { "index": 0 } },
                    "message": { "id": "default", "arguments": ["req.query", "fs.readFile"] },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": "file:///custom/workspace/api/handler.ts",
                                "uriBaseId": "%SRCROOT%"
                            },
                            "region": { "startLine": 18, "startColumn": 9 }
                        }
                    }],
                    "codeFlows": [{
                        "threadFlows": [{
                            "locations": [{
                                "location": {
                                    "physicalLocation": {
                                        "artifactLocation": { "uri": "api/routes.ts" },
                                        "region": { "startLine": 5 }
                                    },
                                    "message": { "text": "entry point" }
                                }
                            }]
                        }]
                    }],
                    "properties": {
                        "reachable": false,
                        "epss": { "score": 0.12 },
                        "kev": { "listed": false }
                    }
                }]
            }]
        })
        .to_string();
        let ext_diags = parse_sarif_json(&ext_sarif);
        assert_eq!(ext_diags.len(), 1);
        assert_eq!(ext_diags[0].code.as_deref(), Some("EXT-101"));
        assert_eq!(ext_diags[0].severity, "warning");
        assert_eq!(ext_diags[0].file.as_deref(), Some("api/handler.ts"));
        assert_eq!(
            ext_diags[0].message,
            "Tainted flow from req.query to fs.readFile"
        );
        assert_eq!(
            ext_diags[0].clean_stack_trace,
            vec!["api/routes.ts:5 (entry point)"]
        );
        let ext_hint = ext_diags[0].hint.as_deref().unwrap();
        assert!(ext_hint.contains("CWE-22"));
        assert!(ext_hint.contains("reachability: unreachable"));
        assert!(ext_hint.contains("EPSS: 0.12"));
        assert!(!ext_hint.contains("KEV"));
        assert!(ext_hint.contains("Docs: https://example.test/rules/EXT-101"));
    }

    #[test]
    fn issue_168_go_subtests_and_sarif_single_pass_substitution() {
        // 1. Go subtest names containing `=`, `+`, `:`, `[0]`, etc.
        let go_log = concat!(
            "=== RUN   TestParse/x=1\n",
            "    parse_test.go:10: t.Log passing subtest\n",
            "--- PASS: TestParse/x=1 (0.00s)\n",
            "=== RUN   TestParse/a+b:case[0]\n",
            "=== PAUSE TestParse/a+b:case[0]\n",
            "=== CONT  TestParse/a+b:case[0]\n",
            "    parse_test.go:25: expected 42, got 0\n",
            "--- FAIL: TestParse/a+b:case[0] (0.01s)\n",
        );
        let go_rep = distill_output(&DistillRequest {
            run_id: "run_go_subtest",
            step_id: "go",
            kind: &DistillerKind::Go,
            raw_stdout: go_log.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:gosub",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(go_rep.diagnostics.len(), 1, "got: {:?}", go_rep.diagnostics);
        assert_eq!(
            go_rep.diagnostics[0].symbol_signature.as_deref(),
            Some("TestParse/a+b:case[0]")
        );

        let go_eq_fail = concat!(
            "=== RUN   TestParse/x=1\n",
            "    parse_test.go:12: mismatch\n",
            "--- FAIL: TestParse/x=1 (0.00s)\n",
        );
        let go_eq_rep = distill_output(&DistillRequest {
            run_id: "run_go_eq",
            step_id: "go",
            kind: &DistillerKind::Go,
            raw_stdout: go_eq_fail.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:goeq",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(go_eq_rep.diagnostics.len(), 1);
        assert_eq!(
            go_eq_rep.diagnostics[0].symbol_signature.as_deref(),
            Some("TestParse/x=1")
        );

        // 2. SARIF messageStrings single-pass placeholder substitution (no double-substitution).
        let sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "scanner",
                        "rules": [{
                            "id": "SARIF-SP",
                            "messageStrings": {
                                "msg": { "text": "Pattern {0} matched {1} with {9} and {foo}" }
                            }
                        }]
                    }
                },
                "results": [{
                    "ruleId": "SARIF-SP",
                    "level": "warning",
                    "message": {
                        "id": "msg",
                        "arguments": ["literal {1}", "second_arg"]
                    }
                }]
            }]
        })
        .to_string();
        let sarif_diags = parse_sarif_json(&sarif);
        assert_eq!(sarif_diags.len(), 1);
        assert_eq!(
            sarif_diags[0].message,
            "Pattern literal {1} matched second_arg with {9} and {foo}"
        );
    }

    #[test]
    fn issue_205_caps_fields_sarif_bomb_go_parallel_abs_file_uri_and_two_byte_esc() {
        // 1. Multi-MiB diagnostic lines are capped across parsers & tail fallback (UTF-8 safe).
        let huge = format!("{}🦀", "a".repeat(20_000));
        let cases = [
            (
                DistillerKind::Cargo,
                format!("error[E0308]: {huge}\n --> src/lib.rs:1:1\n"),
            ),
            (
                DistillerKind::Tsc,
                format!("src/a.ts(1,1): error TS2322: {huge}\n"),
            ),
            (
                DistillerKind::Pytest,
                format!("tests/t.py:1: AssertionError: {huge}\n"),
            ),
            (DistillerKind::Go, format!("    a_test.go:1: {huge}\n")),
            (
                DistillerKind::Generic,
                format!("app.log:1: error: {huge}\n"),
            ),
            (DistillerKind::Generic, huge.clone()),
        ];
        for (kind, payload) in cases {
            let rep = distill_output(&DistillRequest {
                run_id: "run_cap",
                step_id: "step",
                kind: &kind,
                raw_stdout: payload.as_bytes(),
                raw_stderr: b"",
                raw_log_cas_hash: "sha256:cap",
                workspace_root: None,
                max_diagnostics: 10,
                max_tokens: None,
            });
            assert!(!rep.diagnostics.is_empty(), "kind={kind:?}");
            for d in &rep.diagnostics {
                assert!(d.message.len() <= MAX_DIAG_MESSAGE_BYTES);
                assert!(d.message.ends_with("..."));
            }
        }

        // 2. SARIF repeated-placeholder amplification bomb stays bounded.
        let bomb_arg = "X".repeat(4096);
        let bomb_tpl = "{0}".repeat(5000);
        let rendered = render_sarif_message(&bomb_tpl, &[serde_json::json!(bomb_arg)]);
        assert!(rendered.len() <= MAX_DIAG_MESSAGE_BYTES);
        assert!(rendered.ends_with("..."));

        let sarif_huge = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "scanner",
                        "rules": [{
                            "id": "BIG-1",
                            "help": { "text": huge.clone() }
                        }]
                    }
                },
                "results": [{
                    "ruleId": "BIG-1",
                    "level": "warning",
                    "message": { "text": huge.clone() },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/a.rs" },
                            "region": {
                                "startLine": 1,
                                "snippet": { "text": huge.clone() }
                            }
                        },
                        "logicalLocations": [{ "fullyQualifiedName": huge }]
                    }]
                }]
            }]
        })
        .to_string();
        let sarif_diags = parse_sarif_json(&sarif_huge);
        assert_eq!(sarif_diags.len(), 1);
        assert!(sarif_diags[0].message.len() <= MAX_DIAG_MESSAGE_BYTES);
        assert!(sarif_diags[0].hint.as_ref().unwrap().len() <= MAX_DIAG_HINT_BYTES);
        assert!(
            sarif_diags[0].ast_context.as_ref().unwrap().snippet.len() <= MAX_DIAG_SNIPPET_BYTES
        );
        assert!(sarif_diags[0].symbol_signature.as_ref().unwrap().len() <= MAX_DIAG_SYMBOL_BYTES);

        // 3. Go t.Parallel() with === NAME, === CONT, === PAUSE attributes interleaved failures cleanly.
        let go_par = concat!(
            "=== RUN   TestOne\n",
            "=== PAUSE TestOne\n",
            "=== RUN   TestTwo\n",
            "=== PAUSE TestTwo\n",
            "=== CONT  TestOne\n",
            "    one_test.go:10: one failed\n",
            "=== CONT  TestTwo\n",
            "    two_test.go:20: two passed noise\n",
            "=== NAME  TestOne\n",
            "    one_test.go:11: one detail\n",
            "--- PASS: TestTwo (0.00s)\n",
            "--- FAIL: TestOne (0.01s)\n",
        );
        let go_rep = distill_output(&DistillRequest {
            run_id: "run_go_name",
            step_id: "go",
            kind: &DistillerKind::Go,
            raw_stdout: go_par.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:goname",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(go_rep.diagnostics.len(), 2, "got: {:?}", go_rep.diagnostics);
        assert_eq!(go_rep.diagnostics[0].file.as_deref(), Some("one_test.go"));
        assert_eq!(
            go_rep.diagnostics[0].symbol_signature.as_deref(),
            Some("TestOne")
        );
        assert_eq!(go_rep.diagnostics[1].file.as_deref(), Some("one_test.go"));
        assert_eq!(
            go_rep.diagnostics[1].symbol_signature.as_deref(),
            Some("TestOne")
        );
        assert!(
            go_rep
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("two passed"))
        );

        // 4. Absolute file:// URIs outside workspace return None; contained ones resolve.
        let ws = tempfile::tempdir().unwrap();
        let bases = HashMap::new();
        assert_eq!(
            normalize_sarif_uri("file:///etc/passwd", None, &bases, Some(ws.path())),
            None
        );
        assert_eq!(
            normalize_sarif_uri("file://localhost/etc/passwd", None, &bases, Some(ws.path())),
            None
        );
        let inside_uri = format!(
            "file://{}/src/ok.rs",
            ws.path().to_string_lossy().trim_end_matches('/')
        );
        assert_eq!(
            normalize_sarif_uri(&inside_uri, None, &bases, Some(ws.path())),
            Some("src/ok.rs".into())
        );

        // 5. strip_ansi removes 2-byte ESC, 3-byte charset, C1 CSI, OSC, and preserves unterminated tails.
        assert_eq!(
            strip_ansi("a\x1bMb\x1bcc\x1b7d\x1b8e\x1b=f\x1b>g\x1b(Bh\u{009B}31mi"),
            "abcdefghi"
        );
        let bad_csi = format!("pre\x1b[{}KEEP", "3".repeat(200));
        assert!(strip_ansi(&bad_csi).ends_with("KEEP"));
        let bad_osc = format!("head\x1b]{}TAIL", "a".repeat(600));
        assert!(strip_ansi(&bad_osc).ends_with("TAIL"));
    }

    #[test]
    fn issue_206_snippet_and_cap_utf8_bytes_cover_all_boundaries() {
        use crate::snippet::{cap_utf8_bytes, is_valid_snippet_rel_path};
        assert_eq!(cap_utf8_bytes("abcdef", 5), "ab...");
        assert_eq!(cap_utf8_bytes("abcdef", 3), "abc");
        assert!(!is_valid_snippet_rel_path(""));
        assert!(!is_valid_snippet_rel_path("a\0b"));
        assert!(!is_valid_snippet_rel_path("../etc/passwd"));
        assert!(!is_valid_snippet_rel_path("/etc/passwd"));
        assert!(is_valid_snippet_rel_path("src/lib.rs"));
        assert!(is_valid_snippet_rel_path("./src/lib.rs"));

        let ws = tempfile::tempdir().unwrap();
        let sample = ws.path().join("sample.txt");
        std::fs::write(&sample, "line1\nline2\nline3\nline4\n").unwrap();

        assert!(extract_snippet(Some(ws.path()), Some(""), Some(1)).is_none());
        assert!(extract_snippet(Some(ws.path()), Some("a\0b"), Some(1)).is_none());
        assert!(extract_snippet(Some(ws.path()), Some("sample.txt"), Some(0)).is_none());
        assert!(extract_snippet(Some(ws.path()), Some("sample.txt"), Some(99)).is_none());

        let ctx = extract_snippet(Some(ws.path()), Some("sample.txt"), Some(2)).unwrap();
        assert_eq!(ctx.snippet, "   1 | line1\n   2 | line2\n   3 | line3");

        for (file, body, expected_sym) in [
            (
                "a.rs",
                "pub async fn serve() {\n  let x = 1;\n}\n",
                "pub async fn serve()",
            ),
            (
                "b.js",
                "function run() {\n  return 1;\n}\n",
                "function run()",
            ),
            (
                "c.ts",
                "export function go() {\n  return 1;\n}\n",
                "export function go()",
            ),
            ("d.py", "async def task():\n  pass\n", "async def task()"),
            ("e.py", "class Box:\n  pass\n", "class Box"),
            ("f.go", "func main() {\n  return\n}\n", "func main()"),
        ] {
            std::fs::write(ws.path().join(file), body).unwrap();
            let found = extract_snippet(Some(ws.path()), Some(file), Some(2)).unwrap();
            assert_eq!(
                found.enclosing_symbol.as_deref(),
                Some(expected_sym),
                "file={file}"
            );
        }
    }

    #[test]
    fn issue_68_cargo_test_panics_backtraces_result_err_and_summary_fallback() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("src")).unwrap();
        std::fs::write(
            ws.path().join("src/math.rs"),
            "pub fn add(a: i32, b: i32) -> i32 {\n    assert_eq!(a, b);\n    a + b\n}\n",
        )
        .unwrap();

        let modern = concat!(
            "running 3 tests\n",
            "test math::tests::adds ... FAILED\n",
            "test math::tests::legacy ... FAILED\n",
            "test math::tests::err_ret ... FAILED\n",
            "test math::tests::no_block ... FAILED\n",
            "failures:\n",
            "\n",
            "---- math::tests::adds stdout ----\n",
            "thread 'math::tests::adds' (42) panicked at src/math.rs:2:5:\n",
            "assertion `left == right` failed\n",
            "  left: 1\n",
            " right: 2\n",
            "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
            "stack backtrace:\n",
            "   0: core::panicking::assert_failed\n",
            "             at /rustc/abc/library/core/src/panicking.rs:10:5\n",
            "   1: demo::math::add\n",
            "             at ./src/math.rs:2:5\n",
            "\n",
            "---- math::tests::legacy stdout ----\n",
            "thread 'math::tests::legacy' panicked at 'boom legacy', src/math.rs:3:5\n",
            "\n",
            "---- math::tests::err_ret stdout ----\n",
            "Error: bad config\n",
            "\n",
            "failures:\n",
            "    math::tests::adds\n",
            "test result: FAILED. 0 passed; 4 failed; 0 ignored\n",
        );

        let rep = distill_output(&DistillRequest {
            run_id: "run_ct",
            step_id: "test",
            kind: &DistillerKind::Auto,
            raw_stdout: modern.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:ct",
            workspace_root: Some(ws.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep.diagnostics.len(), 4, "got: {:?}", rep.diagnostics);

        let d0 = &rep.diagnostics[0];
        assert_eq!(d0.category, "test_failure");
        assert_eq!(d0.code.as_deref(), Some("panic"));
        assert_eq!(d0.file.as_deref(), Some("src/math.rs"));
        assert_eq!(d0.line, Some(2));
        assert_eq!(d0.column, Some(5));
        assert_eq!(d0.symbol_signature.as_deref(), Some("math::tests::adds"));
        assert!(d0.message.contains("assertion `left == right` failed"));
        assert!(!d0.message.starts_with(" | "));
        assert!(d0.message.contains("left: 1"));
        assert_eq!(
            d0.clean_stack_trace,
            vec!["src/math.rs:2:5 (demo::math::add)"]
        );
        assert_eq!(
            d0.ast_context
                .as_ref()
                .and_then(|c| c.enclosing_symbol.as_deref()),
            Some("pub fn add(a: i32, b: i32) -> i32")
        );

        assert_eq!(rep.diagnostics[1].message, "boom legacy");
        assert_eq!(rep.diagnostics[1].line, Some(3));
        assert_eq!(rep.diagnostics[2].code.as_deref(), Some("test_error"));
        assert_eq!(rep.diagnostics[2].message, "Error: bad config");
        assert_eq!(rep.diagnostics[3].code.as_deref(), Some("test_failed"));
        assert_eq!(
            rep.diagnostics[3].symbol_signature.as_deref(),
            Some("math::tests::no_block")
        );
    }

    #[test]
    fn issue_68_jest_vitest_suite_errors_and_node_modules_filtering() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("src")).unwrap();
        std::fs::write(
            ws.path().join("src/sum.ts"),
            "export const sum = (a: number, b: number) => {\n  return a + b;\n};\n",
        )
        .unwrap();

        let jest_log = concat!(
            "FAIL src/sum.test.ts\n",
            "  ● math › adds numbers\n",
            "\n",
            "    Expected: 5\n",
            "    Received: 4\n",
            "\n",
            "      at Object.<anonymous> (node_modules/expect/build/index.js:12:3)\n",
            "      at sum (src/sum.ts:2:3)\n",
            "      at ../../etc/passwd:1:1\n",
            "\n",
            "  ● Test suite failed to run\n",
            "\n",
            "    SyntaxError: Unexpected token\n",
            "\n",
            "      at src/sum.ts:1:1\n",
            "\n",
            "Test Suites: 1 failed, 1 total\n",
        );
        let j_rep = distill_output(&DistillRequest {
            run_id: "run_jest",
            step_id: "unit",
            kind: &DistillerKind::Auto,
            raw_stdout: b"",
            raw_stderr: jest_log.as_bytes(),
            raw_log_cas_hash: "sha256:jest",
            workspace_root: Some(ws.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(j_rep.diagnostics.len(), 2, "got: {:?}", j_rep.diagnostics);
        assert_eq!(j_rep.diagnostics[0].file.as_deref(), Some("src/sum.ts"));
        assert_eq!(j_rep.diagnostics[0].line, Some(2));
        assert_eq!(j_rep.diagnostics[0].column, Some(3));
        assert_eq!(
            j_rep.diagnostics[0].clean_stack_trace,
            vec!["src/sum.ts:2:3 (sum)"]
        );
        assert!(j_rep.diagnostics[0].message.contains("Expected: 5"));
        assert_eq!(
            j_rep.diagnostics[0]
                .ast_context
                .as_ref()
                .and_then(|c| c.enclosing_symbol.as_deref()),
            Some("export const sum = (a: number, b: number) =>")
        );
        assert_eq!(j_rep.diagnostics[1].category, "compile_error");
        assert_eq!(j_rep.diagnostics[1].code.as_deref(), Some("SyntaxError"));

        let vitest_log = concat!(
            " FAIL  src/sum.test.ts > math > adds\n",
            "AssertionError: expected 4 to be 5\n",
            "- Expected\n",
            "+ Received\n",
            " ❯ sum src/sum.ts:2:3\n",
            "Test Files  1 failed (1)\n",
        );
        let v_rep = distill_output(&DistillRequest {
            run_id: "run_vitest",
            step_id: "unit",
            kind: &DistillerKind::Jest,
            raw_stdout: vitest_log.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:vitest",
            workspace_root: Some(ws.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(v_rep.diagnostics.len(), 1);
        assert_eq!(v_rep.diagnostics[0].code.as_deref(), Some("AssertionError"));
        assert_eq!(v_rep.diagnostics[0].file.as_deref(), Some("src/sum.ts"));
        assert_eq!(v_rep.diagnostics[0].line, Some(2));
        assert_eq!(
            v_rep.diagnostics[0].symbol_signature.as_deref(),
            Some("math > adds")
        );
        assert!(DiagnosticParserRegistry::builtin().get("vitest").is_some());
    }

    #[test]
    fn issue_68_junit_xml_xxe_safety_maven_gradle_and_javac() {
        let ws = tempfile::tempdir().unwrap();
        let java_dir = ws.path().join("src/test/java/com/acme");
        std::fs::create_dir_all(&java_dir).unwrap();
        std::fs::write(
            java_dir.join("CalcTest.java"),
            "package com.acme;\npublic class CalcTest {\n  @Test\n  @Override\n  public void adds() {\n    assertEquals(5, 2 + 2);\n  }\n}\n",
        )
        .unwrap();

        let xml = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!-- comment -->\n",
            "<!DOCTYPE testsuites [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\n",
            "<testsuites>\n",
            "  <testsuite name=\"com.acme.CalcTest\" tests=\"2\" failures=\"1\" errors=\"1\">\n",
            "    <testcase classname=\"com.acme.CalcTest\" name=\"adds\">\n",
            "      <failure type=\"org.opentest4j.AssertionFailedError\" message=\"expected &lt;5&gt; but got &quot;4&quot;\">\n",
            "<![CDATA[AssertionFailedError: &xxe; literal\n",
            "\tat org.junit.jupiter.api.Assertions.assertEquals(Assertions.java:100)\n",
            "\tat com.acme.CalcTest.adds(CalcTest.java:6)\n",
            "]]>\n",
            "      </failure>\n",
            "    </testcase>\n",
            "    <testcase classname=\"com.acme.CalcTest\" name=\"boom\">\n",
            "      <error type=\"java.lang.IllegalStateException\" message=\"boom &#x21;\"/>\n",
            "    </testcase>\n",
            "    <testcase classname=\"com.acme.CalcTest\" name=\"ok\"/>\n",
            "  </testsuite>\n",
            "</testsuites>\n",
        );
        let xml_rep = distill_output(&DistillRequest {
            run_id: "run_junit",
            step_id: "test",
            kind: &DistillerKind::Auto,
            raw_stdout: xml.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:junit",
            workspace_root: Some(ws.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(
            xml_rep.diagnostics.len(),
            2,
            "got: {:?}",
            xml_rep.diagnostics
        );
        let d0 = &xml_rep.diagnostics[0];
        assert_eq!(d0.code.as_deref(), Some("AssertionFailedError"));
        assert_eq!(d0.symbol_signature.as_deref(), Some("CalcTest#adds"));
        assert_eq!(d0.message, "expected <5> but got \"4\"");
        assert_eq!(
            d0.file.as_deref(),
            Some("src/test/java/com/acme/CalcTest.java")
        );
        assert_eq!(d0.line, Some(6));
        assert_eq!(
            d0.clean_stack_trace,
            vec!["src/test/java/com/acme/CalcTest.java:6 (com.acme.CalcTest.adds)"]
        );
        assert_eq!(
            d0.ast_context
                .as_ref()
                .and_then(|c| c.enclosing_symbol.as_deref()),
            Some("public void adds()")
        );
        assert_eq!(
            xml_rep.diagnostics[1].code.as_deref(),
            Some("IllegalStateException")
        );
        assert_eq!(xml_rep.diagnostics[1].message, "boom !");

        // Clean 0-failure JUnit XML suppresses fallback under Junit preset, not non-XML errors.
        let clean_xml = "<testsuite name=\"ok\" tests=\"1\" failures=\"0\"><testcase classname=\"A\" name=\"b\"/></testsuite>";
        let clean_rep = distill_output(&DistillRequest {
            run_id: "run_clean_junit",
            step_id: "test",
            kind: &DistillerKind::Junit,
            raw_stdout: clean_xml.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:cj",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert!(clean_rep.diagnostics.is_empty());

        let auto_clean_plus_err = format!("{clean_xml}\nfatal: JVM crashed\n");
        let auto_rep = distill_output(&DistillRequest {
            run_id: "run_clean_auto",
            step_id: "test",
            kind: &DistillerKind::Auto,
            raw_stdout: auto_clean_plus_err.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:ca",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(auto_rep.diagnostics.len(), 1);
        assert!(auto_rep.diagnostics[0].message.contains("JVM crashed"));

        let mvn_gradle = concat!(
            "[ERROR] src/test/java/com/acme/CalcTest.java:[6,5] cannot find symbol\n",
            "src/test/java/com/acme/CalcTest.java:6: error: incompatible types\n",
            "[ERROR] com.acme.CalcTest.adds -- Time elapsed: 0.01 s <<< FAILURE!\n",
            "java.lang.AssertionError: bad sum\n",
            "\tat com.acme.CalcTest.adds(CalcTest.java:6)\n",
            "\n",
            "[ERROR] fails(com.acme.CalcTest)  Time elapsed: 0.02 s  <<< ERROR!\n",
            "java.lang.NullPointerException: null\n",
            "\tat com.acme.CalcTest.adds(CalcTest.java:6)\n",
            "\n",
            "com.acme.CalcTest > gradleCase() FAILED\n",
            "    java.lang.AssertionError: wrong\n",
            "        at com.acme.CalcTest.adds(CalcTest.java:6)\n",
        );
        let mg_rep = distill_output(&DistillRequest {
            run_id: "run_mg",
            step_id: "java",
            kind: &DistillerKind::Junit,
            raw_stdout: mvn_gradle.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:mg",
            workspace_root: Some(ws.path()),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(mg_rep.diagnostics.len(), 5, "got: {:?}", mg_rep.diagnostics);
        assert_eq!(mg_rep.diagnostics[0].category, "compile_error");
        assert_eq!(mg_rep.diagnostics[1].category, "compile_error");
        assert_eq!(
            mg_rep.diagnostics[2].symbol_signature.as_deref(),
            Some("CalcTest#adds")
        );
        assert_eq!(
            mg_rep.diagnostics[3].symbol_signature.as_deref(),
            Some("CalcTest#fails")
        );
        assert_eq!(
            mg_rep.diagnostics[4].symbol_signature.as_deref(),
            Some("CalcTest#gradleCase")
        );
        assert!(DiagnosticParserRegistry::builtin().get("maven").is_some());
        assert!(DiagnosticParserRegistry::builtin().get("gradle").is_some());
        assert!(DiagnosticParserRegistry::builtin().get("javac").is_some());
    }

    #[test]
    fn issue_68_custom_registry_ast_context_edges_and_max_tokens_budget() {
        use crate::snippet::{
            ast_language_for_snippet_path, extract_enclosing_symbol_with_ast_limit,
            normalize_workspace_rel_path,
        };
        use sumex_core::AstLanguage;

        struct CustomParser;
        impl DiagnosticParser for CustomParser {
            fn id(&self) -> &'static str {
                "custom-demo"
            }
            fn matches_alias(&self, name: &str) -> bool {
                name.eq_ignore_ascii_case("cdemo")
            }
            fn auto_priority(&self) -> u16 {
                1
            }
            fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
                if input.combined.contains("CUSTOM_BOOM") {
                    ParseOutcome {
                        diagnostics: vec![DistilledDiagnostic {
                            id: "diag_1".into(),
                            severity: "error".into(),
                            category: "custom".into(),
                            code: Some("C001".into()),
                            file: None,
                            line: None,
                            column: None,
                            end_line: None,
                            symbol_signature: None,
                            ast_context: None,
                            message: "custom hit".into(),
                            clean_stack_trace: vec![],
                            hint: None,
                        }],
                        suppress_tail_fallback: false,
                    }
                } else {
                    ParseOutcome::default()
                }
            }
        }

        let mut reg = DiagnosticParserRegistry::with_builtins();
        reg.register(Box::new(CustomParser));
        assert_eq!(reg.parser_ids().first().copied(), Some("custom-demo"));
        assert!(reg.get("cdemo").is_some());
        let custom_rep = distill_output_with_registry(
            &DistillRequest {
                run_id: "r_custom",
                step_id: "s",
                kind: &DistillerKind::Auto,
                raw_stdout: b"CUSTOM_BOOM",
                raw_stderr: b"",
                raw_log_cas_hash: "sha256:c",
                workspace_root: None,
                max_diagnostics: 10,
                max_tokens: None,
            },
            &reg,
        );
        assert_eq!(custom_rep.diagnostics.len(), 1);
        assert_eq!(custom_rep.diagnostics[0].code.as_deref(), Some("C001"));

        // Sibling nested function must NOT steal enclosing function; AST byte limit & non-AST fallback work.
        let rust_nested = "pub(crate) fn outer() {\n    fn inner() {}\n    let y = 1;\n}\n";
        let rust_lines: Vec<&str> = rust_nested.lines().collect();
        assert_eq!(
            extract_enclosing_symbol_with_ast_limit(
                Path::new("src/lib.rs"),
                rust_nested,
                &rust_lines,
                3,
                1024
            )
            .as_deref(),
            Some("pub(crate) fn outer()")
        );
        assert_eq!(
            extract_enclosing_symbol_with_ast_limit(
                Path::new("src/lib.rs"),
                rust_nested,
                &rust_lines,
                3,
                rust_nested.len() - 1
            ),
            None
        );
        assert_eq!(
            extract_enclosing_symbol_with_ast_limit(
                Path::new("src/lib.rs"),
                rust_nested,
                &rust_lines,
                3,
                rust_nested.len()
            )
            .as_deref(),
            Some("pub(crate) fn outer()")
        );

        for (ext_file, src, expected) in [
            (
                "a.mjs",
                "function helper() {\n  return 1;\n}\n",
                "function helper()",
            ),
            (
                "b.cjs",
                "const run = () => {\n  return 2;\n};\n",
                "const run = () =>",
            ),
            (
                "c.jsx",
                "function App() {\n  return <div />;\n}\n",
                "function App()",
            ),
            (
                "d.rb",
                "class Widget\n  def draw\n    x = 1\n  end\nend\n",
                "def draw",
            ),
            (
                "e.php",
                "function greet() {\n  return 1;\n}\n",
                "function greet()",
            ),
            ("f.kt", "class Box {\n  val x = 1\n}\n", "class Box"),
        ] {
            let lns: Vec<&str> = src.lines().collect();
            let line_idx = lns.len().saturating_sub(1);
            assert_eq!(
                extract_enclosing_symbol_with_ast_limit(
                    Path::new(ext_file),
                    src,
                    &lns,
                    line_idx,
                    1024
                )
                .as_deref(),
                Some(expected),
                "file={ext_file}"
            );
        }

        assert_eq!(
            ast_language_for_snippet_path(Path::new("c.jsx")),
            Some(AstLanguage::Tsx)
        );
        // Verify MAX_SNIPPET_AST_BYTES allows > 1.5 KiB files through extract_snippet.
        let medium_rs = format!(
            "pub fn medium() {{\n{}\n    let z = 1;\n}}\n",
            "    // pad line\n".repeat(120)
        );
        assert!(medium_rs.len() > 1500);
        let med_dir = tempfile::tempdir().unwrap();
        std::fs::write(med_dir.path().join("med.rs"), &medium_rs).unwrap();
        let med_ctx = extract_snippet(Some(med_dir.path()), Some("med.rs"), Some(122)).unwrap();
        assert_eq!(med_ctx.enclosing_symbol.as_deref(), Some("pub fn medium()"));

        // normalize_workspace_rel_path containment checks
        let ws = tempfile::tempdir().unwrap();
        assert_eq!(normalize_workspace_rel_path("", Some(ws.path())), None);
        assert_eq!(
            normalize_workspace_rel_path("a\0b.rs", Some(ws.path())),
            None
        );
        assert_eq!(
            normalize_workspace_rel_path("https://example.com/a.rs", Some(ws.path())),
            None
        );
        assert_eq!(
            normalize_workspace_rel_path("../secret.rs", Some(ws.path())),
            None
        );
        assert_eq!(
            normalize_workspace_rel_path("C:/Windows/a.rs", Some(ws.path())),
            None
        );
        assert_eq!(
            normalize_workspace_rel_path("/etc/passwd", Some(ws.path())),
            None
        );
        assert_eq!(
            normalize_workspace_rel_path("./src\\lib.rs", Some(ws.path())).as_deref(),
            Some("src/lib.rs")
        );
        let abs_inside = format!("{}/src/lib.rs", ws.path().display());
        assert_eq!(
            normalize_workspace_rel_path(&abs_inside, Some(ws.path())).as_deref(),
            Some("src/lib.rs")
        );

        // max_tokens progressive degradation
        assert_eq!(estimate_tokens(0), 0);
        assert_eq!(estimate_tokens(1), 1);
        assert_eq!(estimate_tokens(4), 1);
        assert_eq!(estimate_tokens(5), 2);

        let make_rich_report = |step_id: &str| DistilledDiagnostics {
            schema_version: "1.0".into(),
            run_id: "r_tok".into(),
            step_id: step_id.into(),
            flakiness: FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: CompressionStats {
                raw_bytes: 5000,
                distilled_bytes: 0,
                compression_ratio: 0.0,
                estimated_tokens_saved: 0,
            },
            raw_log_cas_hash: "sha256:tok".into(),
            diagnostics: vec![
                DistilledDiagnostic {
                    id: "diag_1".into(),
                    severity: "error".into(),
                    category: "compile_error".into(),
                    code: Some("E0308".into()),
                    file: Some("src/lib.rs".into()),
                    line: Some(10),
                    column: Some(5),
                    end_line: Some(10),
                    symbol_signature: Some("fn a()".into()),
                    ast_context: Some(AstContext {
                        enclosing_symbol: Some("fn a()".into()),
                        snippet: "x".repeat(300),
                    }),
                    message: format!("{}🦀", "m".repeat(300)),
                    clean_stack_trace: vec!["src/lib.rs:10".into(), "src/main.rs:2".into()],
                    hint: Some("h".repeat(200)),
                },
                DistilledDiagnostic {
                    id: "diag_2".into(),
                    severity: "error".into(),
                    category: "compile_error".into(),
                    code: Some("E0425".into()),
                    file: None,
                    line: None,
                    column: None,
                    end_line: None,
                    symbol_signature: None,
                    ast_context: None,
                    message: "second error".into(),
                    clean_stack_trace: vec![],
                    hint: None,
                },
            ],
            truncated_count: 0,
            workdir: None,
        };

        let mut zero_rep = make_rich_report("zero");
        apply_token_budget(&mut zero_rep, 0);
        assert!(zero_rep.diagnostics.is_empty());
        assert_eq!(zero_rep.truncated_count, 2);

        let mut med_rep = make_rich_report("med");
        apply_token_budget(&mut med_rep, 180);
        assert_eq!(med_rep.diagnostics.len(), 1);
        assert!(med_rep.truncated_count >= 1);
        assert!(estimate_tokens(med_rep.compression.distilled_bytes) <= 180);
        assert!(med_rep.diagnostics[0].clean_stack_trace.is_empty());
        assert!(med_rep.diagnostics[0].ast_context.is_none());
        assert!(med_rep.diagnostics[0].hint.is_none());

        let mut tiny_rep = make_rich_report("tiny");
        apply_token_budget(&mut tiny_rep, 10);
        assert!(tiny_rep.diagnostics.is_empty());
        assert_eq!(tiny_rep.truncated_count, 2);

        let mut multi = vec![make_rich_report("s1"), make_rich_report("s2")];
        apply_token_budget_to_reports(&mut multi, 220);
        let multi_bytes = serde_json::to_string(&multi).unwrap().len();
        assert!(
            estimate_tokens(multi_bytes) <= 220,
            "multi_bytes={multi_bytes}"
        );

        let mut multi_zero = vec![make_rich_report("s1")];
        apply_token_budget_to_reports(&mut multi_zero, 0);
        assert!(multi_zero.is_empty());
    }

    #[test]
    fn issue_68_kills_budget_registry_cargo_jest_and_junit_mutants() {
        use crate::budget::refresh_compression_stats;
        use crate::registry::DiagnosticParserRegistry;

        let mk_diag = |id: &str, msg: &str| DistilledDiagnostic {
            id: id.into(),
            severity: "error".into(),
            category: "compile_error".into(),
            code: Some("E0001".into()),
            file: None,
            line: None,
            column: None,
            end_line: None,
            symbol_signature: None,
            ast_context: None,
            message: msg.into(),
            clean_stack_trace: vec![],
            hint: None,
        };
        let mk_rep = |step_id: &str, raw_bytes: usize, diags: Vec<DistilledDiagnostic>| {
            DistilledDiagnostics {
                schema_version: "1.0".into(),
                run_id: "r".into(),
                step_id: step_id.into(),
                flakiness: FlakinessReport {
                    verified_deterministic: true,
                    reexecutions: 0,
                    flaky_detected: false,
                },
                compression: CompressionStats {
                    raw_bytes,
                    distilled_bytes: 0,
                    compression_ratio: 0.0,
                    estimated_tokens_saved: 0,
                },
                raw_log_cas_hash: "sha256:b".into(),
                diagnostics: diags,
                truncated_count: 0,
                workdir: None,
            }
        };

        // 1. budget.rs: refresh_compression_stats exact math and raw_bytes == 0.
        let mut r_zero = mk_rep("z", 0, vec![]);
        refresh_compression_stats(&mut r_zero);
        assert!(!r_zero.compression.compression_ratio.is_nan());
        assert_eq!(r_zero.compression.compression_ratio, 0.0);
        assert_eq!(r_zero.compression.estimated_tokens_saved, 0);

        let mut r_known = mk_rep("k", 1000, vec![mk_diag("diag_1", "short")]);
        refresh_compression_stats(&mut r_known);
        let d_len = r_known.compression.distilled_bytes;
        assert!(d_len > 0 && d_len < 1000);
        let expected_ratio =
            (((1.0 - (d_len as f64 / 1000.0)).clamp(0.0, 1.0)) * 1000.0).round() / 1000.0;
        assert_eq!(r_known.compression.compression_ratio, expected_ratio);
        assert_eq!(
            r_known.compression.estimated_tokens_saved,
            (1000 - d_len) / 4
        );

        // Exact-fit 2-diag, 1-diag, 2-report, and 1-report boundaries + empty-message shrink break.
        let pad_to_mult4 = |mut rep: DistilledDiagnostics| -> (DistilledDiagnostics, usize) {
            for _ in 0..8 {
                refresh_compression_stats(&mut rep);
                let cur = serde_json::to_string(&rep).unwrap().len();
                let rem = (4 - (cur % 4)) % 4;
                if rem == 0 {
                    break;
                }
                rep.diagnostics[0].message.push_str(&"p".repeat(rem));
            }
            refresh_compression_stats(&mut rep);
            let len = serde_json::to_string(&rep).unwrap().len();
            assert_eq!(len % 4, 0);
            (rep, len / 4)
        };
        let (mut two_fit, two_tok) = pad_to_mult4(mk_rep(
            "t2",
            2000,
            vec![mk_diag("diag_1", "aaa"), mk_diag("diag_2", "bbb")],
        ));
        let two_orig_msg = two_fit.diagnostics[0].message.clone();
        apply_token_budget(&mut two_fit, two_tok);
        assert_eq!(two_fit.diagnostics.len(), 2);
        assert_eq!(two_fit.truncated_count, 0);
        assert_eq!(two_fit.diagnostics[0].message, two_orig_msg);

        let (mut one_fit, one_tok) =
            pad_to_mult4(mk_rep("t1", 2000, vec![mk_diag("diag_1", "exact")]));
        let one_orig_msg = one_fit.diagnostics[0].message.clone();
        apply_token_budget(&mut one_fit, one_tok);
        assert_eq!(one_fit.diagnostics.len(), 1);
        assert_eq!(one_fit.truncated_count, 0);
        assert_eq!(one_fit.diagnostics[0].message, one_orig_msg);

        let mut empty_msg_tiny = mk_rep("em", 500, vec![mk_diag("diag_1", "")]);
        apply_token_budget(&mut empty_msg_tiny, 10);
        assert!(empty_msg_tiny.diagnostics.is_empty());
        assert_eq!(empty_msg_tiny.truncated_count, 1);

        let mut two_reps = vec![
            mk_rep("s1", 500, vec![mk_diag("diag_1", "a")]),
            mk_rep("s2", 500, vec![mk_diag("diag_1", "b")]),
        ];
        for r in &mut two_reps {
            refresh_compression_stats(r);
        }
        for _ in 0..8 {
            refresh_compression_stats(&mut two_reps[0]);
            let cur = serde_json::to_string(&two_reps).unwrap().len();
            let rem_arr = (4 - (cur % 4)) % 4;
            if rem_arr == 0 {
                break;
            }
            two_reps[0].diagnostics[0]
                .message
                .push_str(&"q".repeat(rem_arr));
        }
        refresh_compression_stats(&mut two_reps[0]);
        let exact_arr_len = serde_json::to_string(&two_reps).unwrap().len();
        assert_eq!(exact_arr_len % 4, 0);
        apply_token_budget_to_reports(&mut two_reps, exact_arr_len / 4);
        assert_eq!(two_reps.len(), 2);
        assert_eq!(two_reps[0].truncated_count, 0);
        assert_eq!(two_reps[1].truncated_count, 0);

        // Single report fitting cleanly vs exceeding max_bytes by 1 byte.
        let mut one_rep_vec = vec![mk_rep("only", 500, vec![mk_diag("diag_1", "abcd")])];
        refresh_compression_stats(&mut one_rep_vec[0]);
        for _ in 0..8 {
            refresh_compression_stats(&mut one_rep_vec[0]);
            let cur = serde_json::to_string(&one_rep_vec).unwrap().len();
            let rem_one = (4 - (cur % 4)) % 4;
            if rem_one == 0 {
                break;
            }
            one_rep_vec[0].diagnostics[0]
                .message
                .push_str(&"z".repeat(rem_one));
        }
        refresh_compression_stats(&mut one_rep_vec[0]);
        let exact_one_len = serde_json::to_string(&one_rep_vec).unwrap().len();
        assert_eq!(exact_one_len % 4, 0);
        let exact_one_tok = exact_one_len / 4;
        let orig_one_msg = one_rep_vec[0].diagnostics[0].message.clone();
        apply_token_budget_to_reports(&mut one_rep_vec, exact_one_tok);
        assert_eq!(one_rep_vec[0].diagnostics[0].message, orig_one_msg);
        assert_eq!(one_rep_vec[0].truncated_count, 0);

        one_rep_vec[0].diagnostics[0].message.push('!');
        apply_token_budget_to_reports(&mut one_rep_vec, exact_one_tok);
        assert_eq!(one_rep_vec.len(), 1);
        assert_eq!(one_rep_vec[0].diagnostics.len(), 1);
        let after_over = serde_json::to_string(&one_rep_vec).unwrap().len();
        assert!(after_over <= exact_one_len);

        // 2. registry.rs: default trait methods, singleton pointer, exact IDs/priorities, low-conf tie-break, confident matches.
        struct DefaultParser;
        impl DiagnosticParser for DefaultParser {
            fn id(&self) -> &'static str {
                "def-p"
            }
            fn parse(&self, _input: &ParserInput<'_>) -> ParseOutcome {
                ParseOutcome::default()
            }
        }
        let dp = DefaultParser;
        assert!(!dp.matches_alias("other"));
        assert_eq!(dp.auto_priority(), 100);
        assert!(std::ptr::eq(
            DiagnosticParserRegistry::builtin(),
            DiagnosticParserRegistry::builtin()
        ));
        let builtin = DiagnosticParserRegistry::builtin();
        let expected_order = [
            ("sarif", 10u16),
            ("junit", 20),
            ("cargo", 30),
            ("tsc", 40),
            ("jest", 50),
            ("pytest", 60),
            ("go", 70),
            ("generic", 90),
        ];
        assert_eq!(
            builtin.parser_ids(),
            expected_order.iter().map(|(id, _)| *id).collect::<Vec<_>>()
        );
        for (id, prio) in expected_order {
            assert_eq!(builtin.get(id).unwrap().auto_priority(), prio, "id={id}");
        }

        struct EmptyP;
        impl DiagnosticParser for EmptyP {
            fn id(&self) -> &'static str {
                "a-empty"
            }
            fn auto_priority(&self) -> u16 {
                1
            }
            fn parse(&self, _input: &ParserInput<'_>) -> ParseOutcome {
                ParseOutcome::default()
            }
        }
        struct LowP(&'static str, u16, &'static str);
        impl DiagnosticParser for LowP {
            fn id(&self) -> &'static str {
                self.0
            }
            fn auto_priority(&self) -> u16 {
                self.1
            }
            fn parse(&self, _input: &ParserInput<'_>) -> ParseOutcome {
                ParseOutcome {
                    diagnostics: vec![DistilledDiagnostic {
                        id: "diag_1".into(),
                        severity: "error".into(),
                        category: "custom".into(),
                        code: None,
                        file: None,
                        line: None,
                        column: None,
                        end_line: None,
                        symbol_signature: None,
                        ast_context: None,
                        message: self.2.into(),
                        clean_stack_trace: vec![],
                        hint: None,
                    }],
                    suppress_tail_fallback: false,
                }
            }
            fn is_confident_auto_match(&self, _outcome: &ParseOutcome) -> bool {
                false
            }
        }
        let mut low_reg = DiagnosticParserRegistry::default();
        low_reg.register(Box::new(EmptyP));
        low_reg.register(Box::new(LowP("b-first", 2, "first")));
        low_reg.register(Box::new(LowP("c-second", 3, "second")));
        let low_out = low_reg.parse_auto(&ParserInput {
            stdout: "",
            stderr: "",
            combined: "",
            workspace_root: None,
        });
        assert_eq!(low_out.diagnostics[0].message, "first");

        // Auto: JUnit beats trailing generic error; Cargo beats tsc with code-only OR file-only.
        let junit_plus_generic = concat!(
            "<testsuite name=\"A\" failures=\"1\"><testcase classname=\"A\" name=\"t\">",
            "<failure type=\"AssertionError\" message=\"boom\"/></testcase></testsuite>\n",
            "foo.txt:1: error: later\n",
        );
        let jg = distill_output(&DistillRequest {
            run_id: "r_jg",
            step_id: "s",
            kind: &DistillerKind::Auto,
            raw_stdout: junit_plus_generic.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:jg",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(jg.diagnostics[0].category, "test_failure");

        let cargo_code_only = "error[E0308]: bad type\nsrc/a.ts(1,1): error TS2322: nope\n";
        let cc = distill_output(&DistillRequest {
            run_id: "r_cc",
            step_id: "s",
            kind: &DistillerKind::Auto,
            raw_stdout: cargo_code_only.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:cc",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(cc.diagnostics[0].code.as_deref(), Some("E0308"));

        let cargo_file_only =
            "error: custom fail\n  --> src/lib.rs:5:1\nsrc/a.ts(1,1): error TS2322: nope\n";
        let cf = distill_output(&DistillRequest {
            run_id: "r_cf",
            step_id: "s",
            kind: &DistillerKind::Auto,
            raw_stdout: cargo_file_only.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:cf",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(cf.diagnostics[0].file.as_deref(), Some("src/lib.rs"));

        // 3. cargo.rs: stdlib-only backtrace, inline+5 continuation cap, test result: break, standalone modern & legacy panics.
        let cargo_edges = concat!(
            "---- t_cap stdout ----\n",
            "thread 't_cap' panicked at src/a.rs:1:1: inline\n",
            "line1\nline2\nline3\nline4\nline5\n",
            "note: run with `RUST_BACKTRACE=1`\n",
            "at ./src/wrong.rs:99:1\n",
            "stack backtrace:\n",
            "   0: core::panicking::panic\n",
            "             at /rustc/dead/library/core/src/panicking.rs:5:1\n",
            "---- t_blank stdout ----\n",
            "thread 't_blank' panicked at src/b.rs:1:1: bmsg\n",
            "\n",
            "after_blank\n",
            "test result: FAILED. 0 passed; 1 failed\n",
            "thread 'standalone_mod' panicked at src/b.rs:2:3:\n",
            "m1\n",
            "m2\n",
            "m3\n",
            "m4\n",
            "m5\n",
            "\n",
            "thread 'standalone_bt' panicked at src/b.rs:3:1:\n",
            "stack backtrace:\n",
            "thread 'standalone_blk' panicked at src/b.rs:4:1:\n",
            "---- next_blk stdout ----\n",
            "test result: FAILED. 0 passed; 1 failed\n",
            "thread 'standalone_sum' panicked at src/b.rs:5:1:\n",
            "test next_sum ... FAILED\n",
            "thread 'standalone_leg' panicked at 'old msg', src/c.rs:4:5\n",
        );
        let ce = distill_output(&DistillRequest {
            run_id: "r_ce",
            step_id: "t",
            kind: &DistillerKind::Cargo,
            raw_stdout: cargo_edges.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:ce",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(ce.diagnostics.len(), 8, "got: {:?}", ce.diagnostics);
        assert!(ce.diagnostics[0].message.starts_with("inline | "));
        assert_eq!(ce.diagnostics[0].message.split(" | ").count(), 4);
        assert_eq!(ce.diagnostics[0].clean_stack_trace.len(), 1);
        assert!(ce.diagnostics[0].clean_stack_trace[0].contains("/rustc/dead/"));
        assert_eq!(ce.diagnostics[1].message, "bmsg");
        assert_eq!(
            ce.diagnostics[2].symbol_signature.as_deref(),
            Some("standalone_mod")
        );
        assert_eq!(ce.diagnostics[2].message.split(" | ").count(), 4);
        assert_eq!(ce.diagnostics[3].message, "test panicked");
        assert_eq!(ce.diagnostics[4].message, "test panicked");
        assert_eq!(ce.diagnostics[5].message, "test panicked");
        assert_eq!(
            ce.diagnostics[6].symbol_signature.as_deref(),
            Some("standalone_leg")
        );
        assert_eq!(ce.diagnostics[6].message, "old msg");
        assert_eq!(
            ce.diagnostics[7].symbol_signature.as_deref(),
            Some("next_sum")
        );

        // 4. jest.rs: bare frame, node_modules-only frame, divider, 4-part message cap, non-suite TypeError, summary breaks.
        let jest_edges = concat!(
            "FAIL src/e.test.ts\n",
            "  ● my test\n",
            "    TypeError: boom\n",
            "    ⎯\n",
            "    p2\n",
            "    p3\n",
            "    p4\n",
            "    p5\n",
            "      at src/e.ts:9:2\n",
            "      at node_modules/pkg/index.js:1:1\n",
            "Tests: 1 failed, 1 total\n",
            "noise_after_tests\n",
            "  ● second test\n",
            "    err2\n",
            "      at node_modules/only/index.js:4:5\n",
            "Test Files 1 failed\n",
            "noise_after_files\n",
            "  ● third test\n",
            "    err3\n",
            "⎯⎯⎯\n",
            "noise_after_divider\n",
            "  ● fourth test\n",
            "    err4\n",
            "Test Suites: 1 failed\n",
            "noise_after_suites\n",
        );
        let je = distill_output(&DistillRequest {
            run_id: "r_je",
            step_id: "j",
            kind: &DistillerKind::Jest,
            raw_stdout: jest_edges.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:je",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(je.diagnostics.len(), 4, "got: {:?}", je.diagnostics);
        assert_eq!(je.diagnostics[0].category, "test_failure");
        assert_eq!(je.diagnostics[0].code.as_deref(), Some("TypeError"));
        assert_eq!(je.diagnostics[0].message, "TypeError: boom | p2 | p3 | p4");
        assert_eq!(je.diagnostics[0].clean_stack_trace, vec!["src/e.ts:9:2"]);
        assert_eq!(
            je.diagnostics[1].clean_stack_trace,
            vec!["node_modules/only/index.js:4:5"]
        );
        assert!(!je.diagnostics[1].message.contains("noise_after_files"));
        assert!(!je.diagnostics[2].message.contains("noise_after_divider"));
        assert!(!je.diagnostics[3].message.contains("noise_after_suites"));

        // 5. junit.rs: single-quoted attrs, DOCTYPE without subset, testcaseExtra, bare <failure>, self-closing <failure/>, framework-only stack, adjacent Maven/Gradle blocks.
        let junit_edges = concat!(
            "<!DOCTYPE testsuites SYSTEM \"junit.dtd\">\n",
            "<testsuites>\n",
            "  <testsuite name='S'>\n",
            "    <testcaseExtra name='ignored'><failure type='Bad' message='nope'/></testcaseExtra>\n",
            "    <testcase classname='com.ex.Foo' name='bare'>\n",
            "      <failureExtra type='Bad' message='nope'/>\n",
            "      <failure>\n",
            "        at org.junit.Assert.fail(Assert.java:10)\n",
            "        real error line\n",
            "      </failure>\n",
            "    </testcase>\n",
            "    <testcase classname='com.ex.Foo' name='empty'>\n",
            "      <failure/>\n",
            "    </testcase>\n",
            "    <testcase classname='com.ex.Foo' name='onlyAt'>\n",
            "      <error>at org.junit.Assert.fail(Assert.java:12)</error>\n",
            "    </testcase>\n",
            "  </testsuite>\n",
            "</testsuites>\n",
        );
        let jue = distill_output(&DistillRequest {
            run_id: "r_jue",
            step_id: "ju",
            kind: &DistillerKind::Junit,
            raw_stdout: junit_edges.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:jue",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(jue.diagnostics.len(), 3, "got: {:?}", jue.diagnostics);
        assert_eq!(
            jue.diagnostics[0].symbol_signature.as_deref(),
            Some("Foo#bare")
        );
        assert_eq!(jue.diagnostics[0].message, "real error line");
        assert_eq!(jue.diagnostics[0].clean_stack_trace.len(), 1);
        assert!(jue.diagnostics[0].clean_stack_trace[0].contains("org.junit.Assert.fail"));
        assert_eq!(jue.diagnostics[1].message, "JUnit test failed");
        assert_eq!(jue.diagnostics[2].message, "JUnit test failed");

        let adj_mg = concat!(
            "[ERROR] com.ex.Foo.one -- Time elapsed: 0.01 s <<< FAILURE!\n",
            "  at com.ex.Foo.one(Foo.java:5)\n",
            "[INFO] separator\n",
            "[ERROR] two(com.ex.Foo)  Time elapsed: 0.02 s  <<< ERROR!\n",
            "  at com.ex.Foo.two(Foo.java:6)\n",
            "> Task :test FAILED\n",
            "com.ex.Foo > three() FAILED\n",
            "    java.lang.IllegalStateException: bad3\n",
            "[ERROR] end\n",
        );
        let amg = distill_output(&DistillRequest {
            run_id: "r_amg",
            step_id: "mg",
            kind: &DistillerKind::Junit,
            raw_stdout: adj_mg.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:amg",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(amg.diagnostics.len(), 3, "got: {:?}", amg.diagnostics);
        assert_eq!(amg.diagnostics[0].message, "test failed");
        assert_eq!(amg.diagnostics[1].message, "test failed");
        assert_eq!(
            amg.diagnostics[2].code.as_deref(),
            Some("IllegalStateException")
        );
        assert_eq!(
            amg.diagnostics[2].message,
            "java.lang.IllegalStateException: bad3"
        );
    }

    #[test]
    fn issue_70_extracts_ssvc_metadata_from_string_object_and_tag() {
        let sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "uirapia" } },
                "results": [
                    {
                        "ruleId": "SEC-1",
                        "level": "error",
                        "message": { "text": "ssvc string" },
                        "properties": { "ssvc": "act" }
                    },
                    {
                        "ruleId": "SEC-2",
                        "level": "warning",
                        "message": { "text": "ssvc object" },
                        "properties": { "ssvc_decision": { "decision": "Track*" } }
                    },
                    {
                        "ruleId": "SEC-3",
                        "level": "note",
                        "message": { "text": "ssvc tag" },
                        "properties": { "tags": ["ssvc:attend"] }
                    },
                    {
                        "ruleId": "INFO-1",
                        "level": "note",
                        "message": { "text": "blank ssvc" },
                        "properties": { "ssvc": "   " }
                    }
                ]
            }]
        });
        let diags = parse_sarif_json(&sarif.to_string());
        assert_eq!(diags.len(), 4);
        assert_eq!(diags[0].category, "security");
        assert!(diags[0].hint.as_deref().unwrap().contains("SSVC: ACT"));
        assert_eq!(diags[1].category, "security");
        assert!(diags[1].hint.as_deref().unwrap().contains("SSVC: TRACK*"));
        assert_eq!(diags[2].category, "security");
        assert!(diags[2].hint.as_deref().unwrap().contains("SSVC: ATTEND"));
        assert_eq!(diags[3].category, "sarif");
        assert!(diags[3].hint.is_none());
    }

    #[test]
    fn wave_c2_sarif_uri_base_id_relative_chains_and_cached_truncation() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("packages/api")).unwrap();
        std::fs::create_dir_all(ws.path().join("sub")).unwrap();
        std::fs::write(
            ws.path().join("packages/api/handler.ts"),
            "export function handle() {\n  return 1;\n}\n",
        )
        .unwrap();
        std::fs::write(ws.path().join("sub/f.rs"), "pub fn run() {\n    ()\n}\n").unwrap();
        let ws_uri = format!(
            "file://{}/",
            ws.path().to_string_lossy().trim_end_matches('/')
        );

        let sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "sec",
                        "rules": [
                            { "id": "DRV-1", "defaultConfiguration": { "level": "error" }, "shortDescription": { "text": "driver rule" } }
                        ]
                    },
                    "extensions": [{
                        "name": "ext",
                        "rules": [
                            { "id": "EXT-9", "defaultConfiguration": { "level": "warning" }, "shortDescription": { "text": "ext rule" } }
                        ]
                    }]
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": { "uri": ws_uri },
                    "PKG": { "uri": "packages/api/" },
                    "API": { "uri": "packages/api/", "uriBaseId": "%SRCROOT%" },
                    "SUB": { "uri": format!("{ws_uri}sub/") },
                    "OUTSIDE": { "uri": "file:///etc/" },
                    "CYC_A": { "uri": "a/", "uriBaseId": "CYC_B" },
                    "CYC_B": { "uri": "b/", "uriBaseId": "CYC_A" },
                    "HTTP_BASE": { "uri": "https://evil.example/src/" },
                    "TRAV_BASE": { "uri": "../escape/" }
                },
                "results": [
                    {
                        "ruleId": "DRV-1",
                        "message": { "text": "relative base" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "handler.ts", "uriBaseId": "PKG" }, "region": { "startLine": 2 } } }]
                    },
                    {
                        "ruleId": "EXT-9",
                        "message": { "text": "chained base" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "handler.ts", "uriBaseId": "API" }, "region": { "startLine": 2 } } }]
                    },
                    {
                        "ruleId": "DRV-1",
                        "level": "note",
                        "message": { "text": "abs inside ws" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "f.rs", "uriBaseId": "SUB" }, "region": { "startLine": 2 } } }]
                    },
                    {
                        "ruleId": "DRV-1",
                        "level": "note",
                        "message": { "text": "foreign abs base" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "passwd", "uriBaseId": "OUTSIDE" }, "region": { "startLine": 1 } } }]
                    },
                    {
                        "ruleId": "DRV-1",
                        "level": "note",
                        "message": { "text": "cycle base" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "x.rs", "uriBaseId": "CYC_A" }, "region": { "startLine": 1 } } }]
                    },
                    {
                        "ruleId": "DRV-1",
                        "level": "note",
                        "message": { "text": "http base" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "x.rs", "uriBaseId": "HTTP_BASE" }, "region": { "startLine": 1 } } }]
                    },
                    {
                        "ruleId": "DRV-1",
                        "level": "note",
                        "message": { "text": "traversal base" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "x.rs", "uriBaseId": "TRAV_BASE" }, "region": { "startLine": 1 } } }]
                    }
                ]
            }]
        })
        .to_string();

        let all = parse_sarif_json_in_workspace(&sarif, Some(ws.path())).unwrap();
        assert_eq!(all.len(), 7);
        assert_eq!(all[0].file.as_deref(), Some("packages/api/handler.ts"));
        assert!(all[0].ast_context.is_some());
        assert_eq!(all[0].severity, "error");
        let chained = all.iter().find(|d| d.message == "chained base").unwrap();
        assert_eq!(chained.file.as_deref(), Some("packages/api/handler.ts"));
        assert_eq!(chained.severity, "warning");
        assert_eq!(
            all.iter()
                .find(|d| d.message == "abs inside ws")
                .unwrap()
                .file
                .as_deref(),
            Some("sub/f.rs")
        );
        for rejected in [
            "foreign abs base",
            "cycle base",
            "http base",
            "traversal base",
        ] {
            assert_eq!(
                all.iter().find(|d| d.message == rejected).unwrap().file,
                None,
                "expected None for {rejected}"
            );
        }

        // Chained %SRCROOT% base still resolves when workspace_root is None.
        let no_ws = parse_sarif_json(&sarif);
        assert_eq!(
            no_ws
                .iter()
                .find(|d| d.message == "chained base")
                .unwrap()
                .file
                .as_deref(),
            Some("packages/api/handler.ts")
        );

        // max_diagnostics = 2 keeps exact truncated_count and enriches kept findings.
        let report = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "sarif",
            kind: &DistillerKind::Sarif,
            raw_stdout: sarif.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: Some(ws.path()),
            max_diagnostics: 2,
            max_tokens: None,
        });
        assert_eq!(report.diagnostics.len(), 2);
        assert_eq!(report.truncated_count, 5);
        assert!(report.diagnostics[0].ast_context.is_some());
        assert!(report.diagnostics[1].ast_context.is_some());

        // Limit = 1 enriches diag_1 ONLY; unlimited enriches both (kills registry.rs:211 & sarif.rs:183).
        let input = ParserInput {
            stdout: &sarif,
            stderr: "",
            combined: &sarif,
            workspace_root: Some(ws.path()),
        };
        let lim1 = DiagnosticParserRegistry::builtin().parse_for_kind_with_limit(
            &DistillerKind::Sarif,
            &input,
            1,
        );
        assert!(lim1.diagnostics[0].ast_context.is_some());
        assert!(lim1.diagnostics[1].ast_context.is_none());
        let unlim =
            DiagnosticParserRegistry::builtin().parse_for_kind(&DistillerKind::Sarif, &input);
        assert!(unlim.diagnostics[0].ast_context.is_some());
        assert!(unlim.diagnostics[1].ast_context.is_some());

        // Additional resolve_sarif_base_chain & normalize_sarif_uri edge cases.
        let mut bases = HashMap::new();
        bases.insert(
            "BS".into(),
            SarifUriBase {
                uri: Some("\\win\\share".into()),
                uri_base_id: None,
            },
        );
        bases.insert(
            "DRV".into(),
            SarifUriBase {
                uri: Some("C:/foo/".into()),
                uri_base_id: None,
            },
        );
        bases.insert(
            "FREL".into(),
            SarifUriBase {
                uri: Some("file://relative/".into()),
                uri_base_id: None,
            },
        );
        bases.insert(
            "BARE_ABS".into(),
            SarifUriBase {
                uri: Some(format!(
                    "{}/sub/",
                    ws.path().to_string_lossy().trim_end_matches('/')
                )),
                uri_base_id: None,
            },
        );
        bases.insert(
            "%SRCROOT%".into(),
            SarifUriBase {
                uri: Some("file:///custom/workspace/".into()),
                uri_base_id: None,
            },
        );
        bases.insert(
            "API".into(),
            SarifUriBase {
                uri: Some("packages/api/".into()),
                uri_base_id: Some("%SRCROOT%".into()),
            },
        );
        bases.insert(
            "SRCROOT".into(),
            SarifUriBase {
                uri: Some("file:///other/host/".into()),
                uri_base_id: None,
            },
        );
        assert_eq!(
            normalize_sarif_uri("x.rs", Some("BS"), &bases, Some(ws.path())),
            None
        );
        assert_eq!(
            normalize_sarif_uri("x.rs", Some("DRV"), &bases, Some(ws.path())),
            None
        );
        assert!(resolve_sarif_base_chain("DRV", &bases).is_none());
        assert_eq!(
            normalize_sarif_uri("x.rs", Some("FREL"), &bases, Some(ws.path())),
            None
        );
        assert_eq!(
            normalize_sarif_uri("f.rs", Some("BARE_ABS"), &bases, Some(ws.path())),
            Some("sub/f.rs".into())
        );
        assert_eq!(
            normalize_sarif_uri(
                "file:///custom/workspace/packages/api/handler.ts",
                Some("API"),
                &bases,
                Some(ws.path())
            ),
            Some("handler.ts".into())
        );
        assert_eq!(
            normalize_sarif_uri("handler.ts", Some("SRCROOT"), &bases, Some(ws.path())),
            Some("handler.ts".into())
        );
    }

    #[test]
    fn wave_c2_absolute_paths_normalized_across_distillers() {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/app.py"), "def boom():\n    assert False\n").unwrap();
        std::fs::write(root.join("src/main.go"), "package main\nfunc main() {}\n").unwrap();
        std::fs::write(root.join("src/app.ts"), "export const x: number = 1;\n").unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();

        let py_abs = root.join("src/app.py").display().to_string();
        let go_abs = root.join("src/main.go").display().to_string();
        let ts_abs = root.join("src/app.ts").display().to_string();
        let rs_abs = root.join("src/lib.rs").display().to_string();

        let py_out = format!(
            "{py_abs}:2: AssertionError: bad\n{py_abs}:1:1: F401 unused\n  File \"{py_abs}\", line 2, in boom\nZeroDivisionError: div\n/outside/x.py:1: ValueError: nope\n"
        );
        let py_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "py",
            kind: &DistillerKind::Pytest,
            raw_stdout: py_out.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: Some(root),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(py_rep.diagnostics[0].file.as_deref(), Some("src/app.py"));
        assert!(py_rep.diagnostics[0].ast_context.is_some());
        assert_eq!(py_rep.diagnostics[1].file.as_deref(), Some("src/app.py"));
        assert_eq!(py_rep.diagnostics[2].file.as_deref(), Some("src/app.py"));
        assert_eq!(py_rep.diagnostics[3].file, None);

        let go_out = format!(
            "{go_abs}:2:1: undefined: missing\n/outside/a.go:1:1: bad\n\tpkg/foo.go:4: indented compile\n=== RUN   TestFoo\npkg/foo_test.go:4: test msg\n\tpkg/foo.go:5: inside test\n--- FAIL: TestFoo\n"
        );
        let go_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "go",
            kind: &DistillerKind::Go,
            raw_stdout: go_out.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: Some(root),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(go_rep.diagnostics[0].file.as_deref(), Some("src/main.go"));
        assert!(go_rep.diagnostics[0].ast_context.is_some());
        assert_eq!(go_rep.diagnostics[1].file, None);
        assert_eq!(go_rep.diagnostics[2].category, "compile_error");
        assert_eq!(go_rep.diagnostics[3].category, "test_failure");
        assert_eq!(go_rep.diagnostics[4].category, "test_failure");
        assert_eq!(
            go_rep.diagnostics[4].symbol_signature.as_deref(),
            Some("TestFoo")
        );

        // Direct registry::parse_for_kind and parse_by_name coverage.
        let reg_input = ParserInput {
            stdout: "error[E0308]: bad\n  --> src/lib.rs:1:1\n",
            stderr: "",
            combined: "error[E0308]: bad\n  --> src/lib.rs:1:1\n",
            workspace_root: Some(root),
        };
        assert!(
            !DiagnosticParserRegistry::builtin()
                .parse_for_kind(&DistillerKind::Cargo, &reg_input)
                .diagnostics
                .is_empty()
        );
        assert!(
            !DiagnosticParserRegistry::builtin()
                .parse_by_name("cargo", &reg_input)
                .diagnostics
                .is_empty()
        );

        let tsc_out = format!("{ts_abs}(1,14): error TS2322: bad\n");
        let tsc_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "tsc",
            kind: &DistillerKind::Tsc,
            raw_stdout: tsc_out.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: Some(root),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(tsc_rep.diagnostics[0].file.as_deref(), Some("src/app.ts"));
        assert!(tsc_rep.diagnostics[0].ast_context.is_some());

        let gen_out = format!("{rs_abs}:1:1: error: boom\n");
        let gen_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "gen",
            kind: &DistillerKind::Generic,
            raw_stdout: gen_out.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: Some(root),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(gen_rep.diagnostics[0].file.as_deref(), Some("src/lib.rs"));
        assert!(gen_rep.diagnostics[0].ast_context.is_some());

        let cargo_json = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "mismatched types",
                "code": { "code": "E0308" },
                "spans": [{ "file_name": rs_abs, "line_start": 1, "column_start": 1, "line_end": 1, "is_primary": true }],
                "children": []
            }
        })
        .to_string();
        let cj_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "cargo-json",
            kind: &DistillerKind::Cargo,
            raw_stdout: cargo_json.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: Some(root),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(cj_rep.diagnostics[0].file.as_deref(), Some("src/lib.rs"));
        assert!(cj_rep.diagnostics[0].ast_context.is_some());

        let rustc_out = format!("error[E0308]: bad\n --> {rs_abs}:1:1\n");
        let rc_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "rustc",
            kind: &DistillerKind::Cargo,
            raw_stdout: b"",
            raw_stderr: rustc_out.as_bytes(),
            raw_log_cas_hash: "sha256:x",
            workspace_root: Some(root),
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rc_rep.diagnostics[0].file.as_deref(), Some("src/lib.rs"));
        assert!(rc_rep.diagnostics[0].ast_context.is_some());
    }

    #[test]
    fn wave_c2_junit_quoted_gt_in_attributes() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="suite" tests="3" failures="2" errors="1">
  <testcase classname="com.acme.MathTest" name="check(a > b)">
    <failure type="AssertionError" message="count > 0">expected > 0</failure>
  </testcase>
  <testcase classname="com.acme.MathTest" name='single(x > y)'>
    <error type='RuntimeException' message='val > max'/>
  </testcase>
</testsuite>"#;
        let diags = junit::parse_junit_xml(xml, None).unwrap();
        assert_eq!(diags.len(), 2, "{diags:?}");
        assert!(diags[0].message.contains("count > 0"), "{:?}", diags[0]);
        assert!(
            diags[0].symbol_signature.as_deref() == Some("MathTest#check(a > b)"),
            "{:?}",
            diags[0]
        );
        assert!(diags[1].message.contains("val > max"), "{:?}", diags[1]);
        assert!(
            diags[1].symbol_signature.as_deref() == Some("MathTest#single(x > y)"),
            "{:?}",
            diags[1]
        );

        let unclosed = r#"<testsuite><testcase name="a > b></testsuite>"#;
        assert_eq!(junit::parse_junit_xml(unclosed, None).unwrap().len(), 0);
    }

    #[test]
    fn wave_c2_balanced_token_budget_preserves_all_steps() {
        let mk_diag = |id: &str, msg: &str, rich: bool| DistilledDiagnostic {
            id: id.into(),
            severity: "error".into(),
            category: "compile_error".into(),
            code: Some("E0001".into()),
            file: Some("src/lib.rs".into()),
            line: Some(1),
            column: Some(1),
            end_line: Some(1),
            symbol_signature: None,
            ast_context: rich.then(|| AstContext {
                enclosing_symbol: Some("fn work()".into()),
                snippet: "x".repeat(200),
            }),
            message: msg.into(),
            clean_stack_trace: if rich {
                vec!["frame1".into(), "frame2".into()]
            } else {
                vec![]
            },
            hint: rich.then(|| "h".repeat(120)),
        };
        let mk_rep = |sid: &str, diags: Vec<DistilledDiagnostic>| DistilledDiagnostics {
            schema_version: "1.0".into(),
            run_id: "r".into(),
            step_id: sid.into(),
            flakiness: FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: CompressionStats {
                raw_bytes: 4000,
                distilled_bytes: 0,
                compression_ratio: 0.0,
                estimated_tokens_saved: 0,
            },
            raw_log_cas_hash: "sha256:b".into(),
            diagnostics: diags,
            truncated_count: 0,
            workdir: None,
        };

        // Case 1: s1 has 5 diags, s2 has 1 diag -> s1 is trimmed while BOTH steps keep >=1 diag.
        let mut multi = vec![
            mk_rep(
                "s1",
                (1..=5)
                    .map(|i| mk_diag(&format!("d{i}"), &"a".repeat(120), false))
                    .collect(),
            ),
            mk_rep("s2", vec![mk_diag("d1", "keep me", false)]),
        ];
        let full_len = serde_json::to_string(&multi).unwrap().len();
        let target_tokens = (full_len - 500) / 4;
        apply_token_budget_to_reports(&mut multi, target_tokens);
        assert_eq!(multi.len(), 2);
        assert!(multi[0].truncated_count >= 1);
        assert!(!multi[0].diagnostics.is_empty());
        assert_eq!(multi[1].diagnostics.len(), 1);
        assert_eq!(multi[1].diagnostics[0].message, "keep me");

        // Case 2: s1 has 1 rich diag, s2 has 1 compact diag -> bulky fields stripped from s1 before dropping s2.
        let mut rich_pair = vec![
            mk_rep("s1", vec![mk_diag("d1", "err1", true)]),
            mk_rep("s2", vec![mk_diag("d1", "err2", false)]),
        ];
        let rich_full = serde_json::to_string(&rich_pair).unwrap().len();
        apply_token_budget_to_reports(&mut rich_pair, (rich_full - 250) / 4);
        assert_eq!(rich_pair.len(), 2);
        assert_eq!(rich_pair[0].diagnostics.len(), 1);
        assert_eq!(rich_pair[1].diagnostics.len(), 1);
        assert!(rich_pair[0].diagnostics[0].clean_stack_trace.is_empty());
        assert!(rich_pair[0].diagnostics[0].ast_context.is_none());

        // Case 3: hint-only bulky field stripped before dropping s2, and no-op returns false.
        let mut hint_diag = mk_diag("d1", "err1", false);
        hint_diag.hint = Some("h".repeat(200));
        let mut hint_pair = vec![
            mk_rep("s1", vec![hint_diag]),
            mk_rep("s2", vec![mk_diag("d1", "err2", false)]),
        ];
        let hint_full = serde_json::to_string(&hint_pair).unwrap().len();
        apply_token_budget_to_reports(&mut hint_pair, (hint_full - 120) / 4);
        assert_eq!(hint_pair.len(), 2);
        assert!(hint_pair[0].diagnostics[0].hint.is_none());
        let mut empty_bulky = vec![mk_rep("s1", vec![mk_diag("d1", "err", false)])];
        assert!(!crate::budget::strip_one_bulky_field(&mut empty_bulky));

        // Exact-fit multi-diag & single-diag-rich boundaries (must NOT trim or strip at == max_bytes).
        let mut exact_multi = vec![
            mk_rep(
                "s1",
                vec![mk_diag("d1", "aaaa", false), mk_diag("d2", "bbbb", false)],
            ),
            mk_rep("s2", vec![mk_diag("d1", "cccc", false)]),
        ];
        for _ in 0..8 {
            for r in &mut exact_multi {
                crate::budget::refresh_compression_stats(r);
            }
            let len = serde_json::to_string(&exact_multi).unwrap().len();
            let rem = (4 - (len % 4)) % 4;
            if rem == 0 {
                break;
            }
            exact_multi[0].diagnostics[0]
                .message
                .push_str(&"p".repeat(rem));
        }
        let exact_multi_len = serde_json::to_string(&exact_multi).unwrap().len();
        assert_eq!(exact_multi_len % 4, 0);
        apply_token_budget_to_reports(&mut exact_multi, exact_multi_len / 4);
        assert_eq!(exact_multi[0].diagnostics.len(), 2);
        assert_eq!(exact_multi[0].truncated_count, 0);

        let mut exact_rich = vec![
            mk_rep("s1", vec![mk_diag("d1", "aaaa", true)]),
            mk_rep("s2", vec![mk_diag("d1", "bbbb", false)]),
        ];
        for _ in 0..8 {
            for r in &mut exact_rich {
                crate::budget::refresh_compression_stats(r);
            }
            let len = serde_json::to_string(&exact_rich).unwrap().len();
            let rem = (4 - (len % 4)) % 4;
            if rem == 0 {
                break;
            }
            exact_rich[0].diagnostics[0]
                .message
                .push_str(&"q".repeat(rem));
        }
        let exact_rich_len = serde_json::to_string(&exact_rich).unwrap().len();
        assert_eq!(exact_rich_len % 4, 0);
        apply_token_budget_to_reports(&mut exact_rich, exact_rich_len / 4);
        assert!(!exact_rich[0].diagnostics[0].clean_stack_trace.is_empty());
        assert!(exact_rich[0].diagnostics[0].ast_context.is_some());
        assert!(exact_rich[0].diagnostics[0].hint.is_some());
    }

    #[test]
    fn issue_326_percent_decode_path_edge_cases() {
        assert_eq!(
            sarif::percent_decode_path("%20a%41%2fb"),
            Some(" aA/b".into())
        );
        assert_eq!(sarif::percent_decode_path("%09"), Some("\t".into()));
        assert_eq!(
            sarif::percent_decode_path("src/lib.rs"),
            Some("src/lib.rs".into())
        );
        assert_eq!(sarif::percent_decode_path("%00"), None);
        assert_eq!(sarif::percent_decode_path("a\0b"), None);
        assert_eq!(sarif::percent_decode_path("%ZZ%2%"), Some("%ZZ%2%".into()));
        assert_eq!(sarif::percent_decode_path("%ff"), None);
    }

    #[test]
    fn issue_423_junit_xml_ignores_cdata_comments_system_out_err_and_skipped() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites><!-- <testcase classname="Fake" name="commented"><failure message="spoof"/></testcase> -->
  <testsuite name="suite">
    <system-out><![CDATA[<testcase classname="Fake" name="suiteOut"><failure message="spoof"/></testcase>]]></system-out>
    <system-err><testcase classname="Fake" name="suiteErr"><error message="spoof"/></testcase></system-err>
    <testcase classname="com.acme.SpoofTest" name="passesWithLog">
      <system-out><![CDATA[</system-out></testcase><failure message="spoof-cdata"/>]]></system-out>
      <system-err>raw </testcase> and <failure type="Spoof" message="spoof-err"/></system-err>
      <skipped message="skip reason"><failure message="spoof-skipped"/></skipped>
    </testcase>
    <testcase classname="com.acme.RealTest" name="realFail">
      <system-out/>
      <system-err/>
      <skipped/>
      <system-out>ignore </testcase> <failure message="nope"/></system-out>
      <failure type="org.opentest4j.AssertionFailedError" message="real msg"><!--hidden-->before<![CDATA[</failure>in-cdata<!--not-comment-->]]>after</failure>
    </testcase>
    <testcase classname="com.acme.BadErr" name="strayLt">
      <error type="IllegalStateException">a < b happened</error>
    </testcase>
    <failure message="outside-testcase"/>
  </testsuite>
</testsuites>"#;
        let diags = junit::parse_junit_xml(xml, None).unwrap();
        assert_eq!(diags.len(), 2, "{diags:?}");
        assert_eq!(
            diags[0].symbol_signature.as_deref(),
            Some("RealTest#realFail")
        );
        assert_eq!(diags[0].code.as_deref(), Some("AssertionFailedError"));
        assert_eq!(diags[0].message, "real msg");

        assert_eq!(diags[1].symbol_signature.as_deref(), Some("BadErr#strayLt"));
        assert_eq!(diags[1].code.as_deref(), Some("IllegalStateException"));
        assert_eq!(diags[1].message, "a < b happened");

        // Verify comment stripped and <!-- inside CDATA kept verbatim when no message attr.
        let body_xml = r#"<testsuite>a < b <testcase classname="com.acme.C" name="m"><failure>pre<!--drop-->x<![CDATA[</failure><!--keep-->]]>y</failure></testcase></testsuite>"#;
        let body_diags = junit::parse_junit_xml(body_xml, None).unwrap();
        assert_eq!(body_diags.len(), 1);
        assert_eq!(body_diags[0].message, "prex</failure><!--keep-->y");

        // Unterminated CDATA / comment inside XML terminate cleanly without panicking.
        let unterminated_cdata =
            r#"<testsuite><testcase classname="A" name="b"><failure><![CDATA[oops"#;
        let ud = junit::parse_junit_xml(unterminated_cdata, None).unwrap();
        assert_eq!(ud.len(), 1);
        assert_eq!(ud[0].message, "oops");

        let unterminated_comment = r#"<testsuite><testcase classname="A" name="b"><!--oops"#;
        assert_eq!(
            junit::parse_junit_xml(unterminated_comment, None)
                .unwrap()
                .len(),
            0
        );

        let unterminated_root_cdata = r#"<testsuite><![CDATA[<testcase name="x"><failure/>"#;
        assert_eq!(
            junit::parse_junit_xml(unterminated_root_cdata, None)
                .unwrap()
                .len(),
            0
        );

        let unterminated_sysout = r#"<testsuite><testcase name="x"><system-out><![CDATA[x"#;
        assert_eq!(
            junit::parse_junit_xml(unterminated_sysout, None)
                .unwrap()
                .len(),
            0
        );

        let root_doctype_boundary = r#"<testsuitesExtra/>"#;
        assert!(junit::parse_junit_xml(root_doctype_boundary, None).is_none());

        let doctype_subset = r#"<?xml version="1.0"?><!DOCTYPE testsuites [<!ENTITY xxe "bad">]><testsuite><testcase classname="com.acme.D" name="t"><error message="boom"/></testcase></testsuite>"#;
        let dt_diags = junit::parse_junit_xml(doctype_subset, None).unwrap();
        assert_eq!(dt_diags.len(), 1);
        assert_eq!(dt_diags[0].message, "boom");

        let self_closing_tc = r#"<testsuite><testcase classname="A" name="ok"/><failure message="after-self-close"/></testsuite>"#;
        assert_eq!(
            junit::parse_junit_xml(self_closing_tc, None).unwrap().len(),
            0
        );
    }

    #[test]
    fn issue_423_junit5_parameterized_display_name_and_stderr_fallback() {
        let text = "\
> Task :test FAILED
[ERROR] com.acme.CalcTest.method(java.lang.String)[1] -- Time elapsed: 0.01 s <<< FAILURE!
org.opentest4j.AssertionFailedError: expected 1 but got 2
\tat com.acme.CalcTest.method(CalcTest.java:14)
[ERROR] com.acme.CalcTest.adds two numbers -- Time elapsed: 0.02 s <<< ERROR!
java.lang.IllegalArgumentException: bad input
\tat com.acme.CalcTest.adds(CalcTest.java:20)
com.acme.CalcTest > gradleCase() FAILED
    java.lang.AssertionError at CalcTest.java:30
com.acme.CalcTest > parse(String) > [1] input=\"bad\" FAILED
    org.opentest4j.AssertionFailedError: nope
Calculator tests > handles negative values FAILED
    java.lang.AssertionError: negative
";
        let diags = junit::parse_maven_gradle_javac_text(text, None);
        assert_eq!(diags.len(), 5, "{diags:?}");
        assert_eq!(
            diags[0].symbol_signature.as_deref(),
            Some("CalcTest#method(java.lang.String)[1]")
        );
        assert_eq!(
            diags[1].symbol_signature.as_deref(),
            Some("CalcTest#adds two numbers")
        );
        assert_eq!(
            diags[2].symbol_signature.as_deref(),
            Some("CalcTest#gradleCase")
        );
        assert_eq!(
            diags[3].symbol_signature.as_deref(),
            Some("CalcTest#parse(String) > [1] input=\"bad\"")
        );
        assert_eq!(
            diags[4].symbol_signature.as_deref(),
            Some("Calculator tests#handles negative values")
        );

        let clean_xml = br#"<?xml version="1.0"?><testsuite tests="1" failures="0"><testcase classname="A" name="ok"/></testsuite>"#;
        let compile_err = b"[ERROR] src/main/java/App.java:[10,5] cannot find symbol\n";
        let rep_err = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "mvn",
            kind: &DistillerKind::Junit,
            raw_stdout: clean_xml,
            raw_stderr: compile_err,
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rep_err.diagnostics.len(), 1, "{rep_err:?}");
        assert_eq!(rep_err.diagnostics[0].category, "compile_error");
        assert_eq!(rep_err.diagnostics[0].line, Some(10));

        // Clean stdout XML + non-javac stderr crash falls back to tail instead of being swallowed.
        let crash_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "mvn",
            kind: &DistillerKind::Junit,
            raw_stdout: clean_xml,
            raw_stderr: b"Exception in thread \"main\" OutOfMemoryError\n",
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(crash_rep.diagnostics.len(), 1, "{crash_rep:?}");
        assert!(
            crash_rep.diagnostics[0]
                .message
                .contains("OutOfMemoryError")
        );

        // Clean stdout XML + failing XML on stderr picks up stderr XML failure.
        let fail_xml = br#"<testsuite><testcase classname="B" name="fail"><failure message="stderr-boom"/></testcase></testsuite>"#;
        let stderr_xml_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "mvn",
            kind: &DistillerKind::Junit,
            raw_stdout: clean_xml,
            raw_stderr: fail_xml,
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(stderr_xml_rep.diagnostics.len(), 1);
        assert_eq!(stderr_xml_rep.diagnostics[0].message, "stderr-boom");

        // Clean stdout XML + empty stderr produces 0 diagnostics.
        let clean_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "mvn",
            kind: &DistillerKind::Junit,
            raw_stdout: clean_xml,
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert!(clean_rep.diagnostics.is_empty());

        // Clean stderr XML + stdout javac error inspects stdout.
        let rev_rep = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "mvn",
            kind: &DistillerKind::Junit,
            raw_stdout: compile_err,
            raw_stderr: clean_xml,
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(rev_rep.diagnostics.len(), 1);
        assert_eq!(rev_rep.diagnostics[0].category, "compile_error");

        // Failing stderr XML + non-empty stdout noise returns stderr XML failure.
        let stderr_fail_with_stdout = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "mvn",
            kind: &DistillerKind::Junit,
            raw_stdout: b"build output line\n",
            raw_stderr: fail_xml,
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(stderr_fail_with_stdout.diagnostics.len(), 1);
        assert_eq!(
            stderr_fail_with_stdout.diagnostics[0].message,
            "stderr-boom"
        );

        // Clean stderr XML + empty stdout returns 0 diagnostics (suppress_tail_fallback).
        let stderr_clean_empty_stdout = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "mvn",
            kind: &DistillerKind::Junit,
            raw_stdout: b"",
            raw_stderr: clean_xml,
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert!(stderr_clean_empty_stdout.diagnostics.is_empty());
    }

    #[test]
    fn issue_423_go_panics_and_subpackage_resolution() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("pkg/a")).unwrap();
        std::fs::create_dir_all(dir.path().join("pkg/b")).unwrap();
        std::fs::create_dir_all(dir.path().join("pkg/uniq")).unwrap();
        std::fs::write(
            dir.path().join("pkg/a/shared_test.go"),
            "package a\nfunc TestAlpha(t *testing.T) {\n\tpanic(\"boom\")\n}\nfunc TestDup(t *testing.T) {}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pkg/b/shared_test.go"),
            "package b\nfunc TestBeta(t *testing.T) {\n\tt.Fatal(\"bad\")\n}\nfunc TestDup(t *testing.T) {}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pkg/uniq/only_test.go"),
            "package uniq\nfunc TestOnly(t *testing.T) {\n\tt.Fatal(\"u\")\n}\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("pkg/sub")).unwrap();
        std::fs::write(
            dir.path().join("pkg/sub/root.go"),
            "package sub\nfunc TestRoot(t *testing.T) {}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("root.go"),
            "package main\nfunc helper() {}\n",
        )
        .unwrap();

        let log = "\
=== RUN   TestAlpha
panic: runtime error: divide by zero [recovered]
\tpanic: runtime error: divide by zero

goroutine 7 [running]:
testing.tRunner.func1.2({0x0, 0x0})
\t/usr/local/go/src/testing/testing.go:1632 +0x230
example.com/demo/pkg/a.TestAlpha(0xc0001)
\tpkg/a/shared_test.go:3 +0x1a
\tpkg/a/shared_test.go:3 +0x1b
goroutine 8 [running]:
example.com/demo/pkg/b.Other()
\tpkg/b/shared_test.go:2 +0x10

=== RUN   TestBeta
    shared_test.go:3: bad
--- FAIL: TestBeta (0.00s)
FAIL\texample.com/demo/pkg/b\t0.002s
?   \texample.com/demo/pkg/notests\t[no test files]
=== RUN   TestDup
    shared_test.go:5: dup-b
--- FAIL: TestDup (0.00s)
FAIL\texample.com/demo/pkg/b\t0.002s
ok  \texample.com/demo/pkg/ok\t0.001s
=== RUN   TestOnly
    only_test.go:3: u
--- FAIL: TestOnly (0.00s)
=== RUN   TestRootAtTop
    root.go:2: top
--- FAIL: TestRootAtTop (0.00s)
FAIL\texample.com/demo/pkg/sub\t0.001s
=== RUN   TestStdlibOnly
panic: stdlib boom

goroutine 9 [running]:
runtime.gopanic(...)
\truntime/panic.go:770 +0x132
exit status 2
\tpkg/a/shared_test.go:3 +0x2b
";
        let diags = registry::DiagnosticParserRegistry::builtin()
            .parse_for_kind(
                &DistillerKind::Go,
                &registry::ParserInput {
                    stdout: log,
                    stderr: "",
                    combined: log,
                    workspace_root: Some(dir.path()),
                },
            )
            .diagnostics;
        assert_eq!(diags.len(), 7, "{diags:?}");

        assert_eq!(diags[0].code.as_deref(), Some("panic"));
        assert_eq!(diags[0].category, "test_failure");
        assert_eq!(diags[0].symbol_signature.as_deref(), Some("TestAlpha"));
        assert_eq!(diags[0].file.as_deref(), Some("pkg/a/shared_test.go"));
        assert_eq!(diags[0].line, Some(3));
        assert!(diags[0].ast_context.is_some());
        assert_eq!(diags[0].clean_stack_trace.len(), 2);
        assert!(diags[0].clean_stack_trace[0].contains("a.TestAlpha"));
        assert_eq!(diags[0].clean_stack_trace[1], "pkg/a/shared_test.go:3");

        assert_eq!(diags[1].file.as_deref(), Some("pkg/b/shared_test.go"));
        assert_eq!(diags[1].line, Some(3));
        assert!(diags[1].ast_context.is_some());

        // TestDup disambiguated strictly by FAIL\t suffix match (both files define func TestDup).
        assert_eq!(diags[2].symbol_signature.as_deref(), Some("TestDup"));
        assert_eq!(diags[2].file.as_deref(), Some("pkg/b/shared_test.go"));

        assert_eq!(diags[3].file.as_deref(), Some("pkg/uniq/only_test.go"));
        assert_eq!(diags[3].line, Some(3));
        assert!(diags[3].ast_context.is_some());

        // Existing root.go must NOT be rewritten to pkg/sub/root.go on FAIL\tpkg/sub.
        assert_eq!(diags[4].file.as_deref(), Some("root.go"));

        assert_eq!(diags[5].code.as_deref(), Some("panic"));
        assert_eq!(diags[5].clean_stack_trace.len(), 1);
        assert!(diags[5].clean_stack_trace[0].contains("runtime/panic.go:770"));

        assert_eq!(diags[6].message, "Go panic");
        assert_eq!(diags[6].file.as_deref(), Some("pkg/a/shared_test.go"));
        assert_eq!(diags[6].line, Some(3));

        // Duplicate basename without FAIL\t resolves via func TestAlpha( scan; existing root.go stays root.go.
        let tier2_log = "\
=== RUN   TestAlpha
    shared_test.go:3: boom
--- FAIL: TestAlpha (0.00s)
=== RUN   TestRoot
    root.go:2: note
--- FAIL: TestRoot (0.00s)
=== RUN   TestNoFile
    only_test.go:3: u
--- FAIL: TestNoFile (0.00s)
";
        let t2 = go::parse_go_text(tier2_log, Some(dir.path()));
        assert_eq!(t2.len(), 3, "{t2:?}");
        assert_eq!(t2[0].file.as_deref(), Some("pkg/a/shared_test.go"));
        assert_eq!(t2[1].file.as_deref(), Some("root.go"));
        assert_eq!(t2[2].file.as_deref(), Some("pkg/uniq/only_test.go"));

        // Ambiguous duplicate basename with no FAIL\t and both defining TestDup stays basename.
        let ambig = "=== RUN   TestDup\n    shared_test.go:5: ambig\n--- FAIL: TestDup (0.00s)\n";
        let ambig_d = go::parse_go_text(ambig, Some(dir.path()));
        assert_eq!(ambig_d.len(), 1);
        assert_eq!(ambig_d[0].file.as_deref(), Some("shared_test.go"));

        // Standalone panic outside any test yields runtime_error.
        let fatal_log = "fatal error: concurrent map writes\n\n\troot.go:2\n";
        let fd = go::parse_go_text(fatal_log, Some(dir.path()));
        assert_eq!(fd.len(), 1);
        assert_eq!(fd[0].category, "runtime_error");
        assert_eq!(fd[0].code.as_deref(), Some("panic"));
    }

    #[test]
    fn issue_423_jest_titleless_fail_tsc_multiline_and_nextest_headers() {
        // 1. Jest titleless FAIL blocks (SyntaxError -> compile_error, Error -> test_failure),
        // verbose checklist discard before `●`, empty FAIL ignored, and Go tab FAIL not hijacked in Auto.
        let jest_log = "\
FAIL src/empty.test.ts
FAIL src/divider_only.test.ts
  ⎯⎯⎯⎯
FAIL src/broken.test.ts [ src/broken.test.ts ]
  SyntaxError: Unexpected token (1:2)
    at parse (src/broken.test.ts:1:2)
FAIL src/crash.test.ts
  Error: Worker crashed
FAIL src/verbose.test.ts
  ✓ passes fine (1 ms)
  ● real failure
    AssertionError: boom
      at check (src/verbose.test.ts:5:1)
Test Suites: 3 failed, 3 total
";
        let jdiags = jest::parse_jest_vitest_text(jest_log, None);
        assert_eq!(jdiags.len(), 3, "{jdiags:?}");
        assert_eq!(jdiags[0].category, "compile_error");
        assert_eq!(jdiags[0].file.as_deref(), Some("src/broken.test.ts"));
        assert_eq!(
            jdiags[0].symbol_signature.as_deref(),
            Some("Test suite failed to run")
        );
        assert_eq!(jdiags[1].category, "test_failure");
        assert_eq!(jdiags[1].file.as_deref(), Some("src/crash.test.ts"));
        assert_eq!(jdiags[2].symbol_signature.as_deref(), Some("real failure"));

        // Go FAIL\t line must NOT match Jest in Auto mode.
        let go_fail = "=== RUN   TestX\n    x_test.go:2: nope\n--- FAIL: TestX (0.00s)\nFAIL\texample.com/x\t0.01s\n";
        let go_auto = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "go",
            kind: &DistillerKind::Auto,
            raw_stdout: go_fail.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(go_auto.diagnostics.len(), 1);
        assert_eq!(
            go_auto.diagnostics[0].symbol_signature.as_deref(),
            Some("TestX")
        );

        // 2. tsc multiline keeps up to 4 indented continuation lines and stops on blank/unindented line.
        let tsc_log = "\
src/app.ts(10,5): error TS2322: Type 'A' is not assignable to type 'B'.
  line1
  line2
\tline3
  line4
  line5-dropped

  ignored-after-blank
src/other.ts:20:2 - error TS2345: Bad arg.
  detail
src/third.ts(1,1): error TS1005: Expected ';'.
";
        let tdiags = tsc::parse_tsc_text(tsc_log, None);
        assert_eq!(tdiags.len(), 3, "{tdiags:?}");
        assert_eq!(
            tdiags[0].message,
            "Type 'A' is not assignable to type 'B'. | line1 | line2 | line3 | line4"
        );
        assert_eq!(tdiags[1].message, "Bad arg. | detail");
        assert_eq!(tdiags[2].message, "Expected ';'.");

        // 3. cargo nextest headers, dedup across STDOUT/STDERR/FAIL summary, timeout summary, and Jest [jsdom] safety.
        let nextest_log = "\
--- STDERR: crate::panic_test ---
thread 'panic_test' panicked at src/lib.rs:9:5:
assertion failed
--- STDOUT: sumex-distill tests::dup_test ---
noise
--- STDERR: sumex-distill tests::dup_test ---
Error: failed cleanly
--- STDERR: other-bin tests::dup_test ---
Error: should be deduped by short_name
--- STDERR: crate::divider_end ---
Error: ended by divider
------------
--- STDERR: crate::summary_end ---
Error: ended by summary
Summary [  30.013s] 4 tests run: 1 passed, 2 failed
FAIL [   0.012s] sumex-distill tests::dup_test
TIMEOUT [  30.000s] (2/4) sumex-distill tests::slow_test
TIMEOUT [  30.000s] (2/4) sumex-distill tests::slow_test
PASS [   0.001s] sumex-distill tests::ok_test
thread 'standalone_p' panicked at src/lib.rs:12:3:
boom
PASS [   0.001s] sumex-distill tests::after_panic
--- STDERR: crate::close_by_status ---
PASS [   0.001s] pkg::bin t_pass
thread 'after_status' panicked at src/lib.rs:2:1:
s-boom
--- STDERR: crate::close_by_div ---
------------
thread 'after_div' panicked at src/lib.rs:3:1:
d-boom
--- STDERR: crate::close_by_sum ---
Summary [   0.010s] 1 tests run: 1 failed
thread 'after_sum' panicked at src/lib.rs:4:1:
sum-boom
";
        let cdiags = cargo::parse_cargo_test_text(nextest_log, None);
        assert_eq!(cdiags.len(), 9, "{cdiags:?}");
        assert_eq!(
            cdiags[0].symbol_signature.as_deref(),
            Some("crate::panic_test")
        );
        assert_eq!(
            cdiags[1].symbol_signature.as_deref(),
            Some("sumex-distill::tests::dup_test")
        );
        assert_eq!(cdiags[1].message, "Error: failed cleanly");
        assert_eq!(
            cdiags[2].symbol_signature.as_deref(),
            Some("crate::divider_end")
        );
        assert_eq!(
            cdiags[3].symbol_signature.as_deref(),
            Some("crate::summary_end")
        );
        assert_eq!(cdiags[4].symbol_signature.as_deref(), Some("standalone_p"));
        assert_eq!(cdiags[4].message, "boom");
        assert_eq!(cdiags[5].symbol_signature.as_deref(), Some("after_status"));
        assert_eq!(cdiags[5].message, "s-boom");
        assert_eq!(cdiags[6].symbol_signature.as_deref(), Some("after_div"));
        assert_eq!(cdiags[6].message, "d-boom");
        assert_eq!(cdiags[7].symbol_signature.as_deref(), Some("after_sum"));
        assert_eq!(cdiags[7].message, "sum-boom");
        assert_eq!(
            cdiags[8].symbol_signature.as_deref(),
            Some("sumex-distill::tests::slow_test")
        );
        assert_eq!(cdiags[8].code.as_deref(), Some("test_failed"));

        // Jest `FAIL [jsdom] ...` must NOT be hijacked by CargoParser in Auto mode.
        let jsdom_jest = "FAIL [jsdom] src/ui.test.ts\n  ● renders\n    Error: bad\n";
        let auto_jest = distill_output(&DistillRequest {
            run_id: "r",
            step_id: "jest",
            kind: &DistillerKind::Auto,
            raw_stdout: jsdom_jest.as_bytes(),
            raw_stderr: b"",
            raw_log_cas_hash: "sha256:x",
            workspace_root: None,
            max_diagnostics: 10,
            max_tokens: None,
        });
        assert_eq!(auto_jest.diagnostics.len(), 1);
        assert_eq!(
            auto_jest.diagnostics[0].symbol_signature.as_deref(),
            Some("renders")
        );
    }

    #[test]
    fn issue_423_shared_snippet_cache_and_parse_with_limit_all_parsers() {
        use crate::registry::{DiagnosticParserRegistry, ParserInput};
        use crate::snippet::enrich_diagnostics_with_snippets;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(
            ws.join("src/lib.rs"),
            "pub fn alpha() {\n    panic!(\"a\");\n}\npub fn beta() {\n    panic!(\"b\");\n}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("src/app.ts"),
            "export function first(): number {\n  return 1;\n}\nexport function second(): string {\n  return 'x';\n}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("src/app.test.js"),
            "function caseOne() {\n  expect(1).toBe(2);\n}\nfunction caseTwo() {\n  expect(3).toBe(4);\n}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("src/mod.py"),
            "def py_one():\n    assert False\n\ndef py_two():\n    assert False\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("src/main.go"),
            "package main\nfunc GoOne() {\n    println(1)\n}\nfunc GoTwo() {\n    println(2)\n}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("src/App.java"),
            "class App {\n  void first() {}\n  void second() {}\n}\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("src/err.txt"),
            "def txt_one():\n    bad1\ndef txt_two():\n    bad2\n",
        )
        .unwrap();

        // Direct edge-case tests for `enrich_diagnostics_with_snippets`.
        let mk_diag = |id: &str, file: &str, line: usize, sig: Option<&str>| DistilledDiagnostic {
            id: id.into(),
            severity: "error".into(),
            category: "compile_error".into(),
            code: None,
            file: Some(file.into()),
            line: Some(line),
            column: None,
            end_line: Some(line),
            symbol_signature: sig.map(String::from),
            ast_context: None,
            message: "msg".into(),
            clean_stack_trace: vec![],
            hint: None,
        };
        let mut empty: Vec<DistilledDiagnostic> = vec![];
        enrich_diagnostics_with_snippets(&mut empty, Some(ws), 5);
        assert!(empty.is_empty());

        let mut no_ws = vec![mk_diag("diag_1", "src/lib.rs", 2, None)];
        enrich_diagnostics_with_snippets(&mut no_ws, None, 5);
        assert!(no_ws[0].ast_context.is_none());

        let mut zero_lim = vec![mk_diag("diag_1", "src/lib.rs", 2, None)];
        enrich_diagnostics_with_snippets(&mut zero_lim, Some(ws), 0);
        assert!(zero_lim[0].ast_context.is_none());

        let preset_ctx = AstContext {
            enclosing_symbol: Some("keep_me".into()),
            snippet: "custom".into(),
        };
        let mut diags = vec![
            DistilledDiagnostic {
                ast_context: Some(preset_ctx),
                ..mk_diag("diag_1", "src/lib.rs", 2, None)
            },
            mk_diag("diag_2", "src/lib.rs", 2, Some("explicit_sig")),
            mk_diag("diag_3", "src/lib.rs", 5, None),
            mk_diag("diag_4", "src/lib.rs", 5, None),
        ];
        enrich_diagnostics_with_snippets(&mut diags, Some(ws), 3);
        assert_eq!(
            diags[0].ast_context.as_ref().map(|c| c.snippet.as_str()),
            Some("custom")
        );
        assert!(diags[1].ast_context.is_some());
        assert_eq!(diags[1].symbol_signature.as_deref(), Some("explicit_sig"));
        assert!(diags[2].ast_context.is_some());
        assert!(
            diags[2]
                .symbol_signature
                .as_deref()
                .is_some_and(|s| s.contains("beta")),
            "{:?}",
            diags[2]
        );
        assert!(diags[3].ast_context.is_none());

        let reg = DiagnosticParserRegistry::builtin();
        let cases: Vec<(DistillerKind, &str, &str)> = vec![
            (
                DistillerKind::Junit,
                "[ERROR] src/App.java:[2,3] err one\n[ERROR] src/App.java:[3,3] err two\n",
                "",
            ),
            (
                DistillerKind::Cargo,
                "error[E0001]: one\n --> src/lib.rs:2:5\nerror[E0002]: two\n --> src/lib.rs:5:5\n",
                "",
            ),
            (
                DistillerKind::Tsc,
                "src/app.ts(2,3): error TS2322: first\nsrc/app.ts(5,3): error TS2322: second\n",
                "",
            ),
            (
                DistillerKind::Jest,
                "FAIL src/app.test.js\n  ● case one\n    expect(1).toBe(2)\n    at caseOne (src/app.test.js:2:3)\n  ● case two\n    expect(3).toBe(4)\n    at caseTwo (src/app.test.js:5:3)\n",
                "",
            ),
            (
                DistillerKind::Pytest,
                "src/mod.py:2:1: E501 first\nsrc/mod.py:5:1: E501 second\n",
                "",
            ),
            (
                DistillerKind::Go,
                "src/main.go:3:5: first\nsrc/main.go:6:5: second\n",
                "",
            ),
            (
                DistillerKind::Generic,
                "src/err.txt:2:1: error: first\nsrc/err.txt:4:1: error: second\n",
                "",
            ),
        ];

        for (kind, stdout, stderr) in cases {
            let combined = format!("{stdout}{stderr}");
            let input = ParserInput {
                stdout,
                stderr,
                combined: &combined,
                workspace_root: Some(ws),
            };
            let limited = reg.parse_for_kind_with_limit(&kind, &input, 1);
            assert_eq!(limited.diagnostics.len(), 2, "kind={kind:?}");
            assert!(
                limited.diagnostics[0].ast_context.is_some(),
                "kind={kind:?} diag0={:?}",
                limited.diagnostics[0]
            );
            assert!(
                limited.diagnostics[1].ast_context.is_none(),
                "kind={kind:?} diag1={:?}",
                limited.diagnostics[1]
            );

            let full = reg.parse_for_kind(&kind, &input);
            assert_eq!(full.diagnostics.len(), 2, "kind={kind:?}");
            assert!(full.diagnostics[0].ast_context.is_some(), "kind={kind:?}");
            assert!(full.diagnostics[1].ast_context.is_some(), "kind={kind:?}");

            let direct = reg.get(kind.as_str()).unwrap().parse(&input);
            assert_eq!(direct.diagnostics.len(), 2, "kind={kind:?}");
            assert!(direct.diagnostics[0].ast_context.is_some(), "kind={kind:?}");
            assert!(direct.diagnostics[1].ast_context.is_some(), "kind={kind:?}");

            let report = distill_output(&DistillRequest {
                run_id: "r",
                step_id: "s",
                kind: &kind,
                raw_stdout: stdout.as_bytes(),
                raw_stderr: stderr.as_bytes(),
                raw_log_cas_hash: "sha256:x",
                workspace_root: Some(ws),
                max_diagnostics: 1,
                max_tokens: None,
            });
            assert_eq!(report.truncated_count, 1, "kind={kind:?}");
            assert_eq!(report.diagnostics.len(), 1, "kind={kind:?}");
            assert!(report.diagnostics[0].ast_context.is_some(), "kind={kind:?}");
        }
    }
}
