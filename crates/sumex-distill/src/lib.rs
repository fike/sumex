// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

pub mod evals;

mod ansi;
mod cargo;
mod generic;
mod go;
mod pytest;
mod sarif;
mod snippet;
mod tsc;

pub use ansi::strip_ansi;
pub use evals::{EvalClient, EvalConfig, EvalVerdict, validate_eval_config};
pub use sarif::{is_sarif_payload, parse_sarif_json};

use cargo::{parse_cargo_json, parse_rustc_text};
use generic::parse_generic;
use go::parse_go_text;
use pytest::parse_pytest_text;
use sarif::parse_sarif_json_in_workspace;
use serde::{Deserialize, Serialize};
use snippet::cap_diagnostic_fields;
use std::path::Path;
use sumex_core::DistillerKind;
use tsc::parse_tsc_text;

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
}

/// Distills raw stdout/stderr into compact, structured LLM-ready JSON diagnostics.
pub fn distill_output(req: &DistillRequest<'_>) -> DistilledDiagnostics {
    let DistillRequest {
        run_id,
        step_id,
        kind,
        raw_stdout,
        raw_stderr,
        raw_log_cas_hash,
        workspace_root,
        max_diagnostics,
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

    let mut recognized_sarif = false;
    let mut all_diags = match kind {
        DistillerKind::Cargo => {
            let mut d = parse_cargo_json(&stdout_str, workspace_root);
            if d.is_empty() {
                d = parse_rustc_text(&combined, workspace_root);
            }
            d
        }
        DistillerKind::Tsc => parse_tsc_text(&combined, workspace_root),
        DistillerKind::Sarif => {
            if let Some(d) = parse_sarif_json_in_workspace(&stdout_str, workspace_root)
                .or_else(|| parse_sarif_json_in_workspace(&stderr_str, workspace_root))
                .or_else(|| parse_sarif_json_in_workspace(&combined, workspace_root))
            {
                recognized_sarif = true;
                d
            } else {
                vec![]
            }
        }
        DistillerKind::Auto => {
            if let Some(sarif_diags) = parse_sarif_json_in_workspace(&stdout_str, workspace_root)
                .or_else(|| parse_sarif_json_in_workspace(&stderr_str, workspace_root))
            {
                recognized_sarif = true;
                sarif_diags
            } else {
                let cargo = parse_cargo_json(&stdout_str, workspace_root);
                if !cargo.is_empty() {
                    cargo
                } else {
                    let rustc = parse_rustc_text(&combined, workspace_root);
                    // Only let rustc text pre-empt tsc/pytest/go/generic when it matched
                    // an unmistakable rustc error code (`E0308`) or `--> file:line:col` span.
                    if rustc.iter().any(|d| d.code.is_some() || d.file.is_some()) {
                        rustc
                    } else {
                        let mut d = parse_tsc_text(&combined, workspace_root);
                        if d.is_empty() {
                            d = parse_pytest_text(&combined, workspace_root);
                        }
                        if d.is_empty() {
                            d = parse_go_text(&combined, workspace_root);
                        }
                        if d.is_empty() {
                            d = parse_generic(&combined, workspace_root);
                        }
                        if d.is_empty() {
                            d = rustc;
                        }
                        d
                    }
                }
            }
        }
        DistillerKind::Pytest => parse_pytest_text(&combined, workspace_root),
        DistillerKind::Go => parse_go_text(&combined, workspace_root),
        DistillerKind::Generic => parse_generic(&combined, workspace_root),
    };

    if !recognized_sarif && all_diags.is_empty() && !combined.trim().is_empty() {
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

    let serialized_len = serde_json::to_string(&report).map(|s| s.len()).unwrap_or(0);
    let ratio = if raw_bytes > 0 {
        (1.0 - (serialized_len as f64 / raw_bytes as f64)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let tokens_saved = raw_bytes.saturating_sub(serialized_len) / 4;
    report.compression = CompressionStats {
        raw_bytes,
        distilled_bytes: serialized_len,
        compression_ratio: (ratio * 1000.0).round() / 1000.0,
        estimated_tokens_saved: tokens_saved,
    };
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
}
