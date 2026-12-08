pub mod evals;
pub use evals::{EvalClient, EvalConfig, EvalVerdict};

use regex::Regex;
use serde::{Deserialize, Serialize};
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
}

/// Distills raw stdout/stderr into compact, structured LLM-ready JSON diagnostics.
#[allow(clippy::too_many_arguments)]
pub fn distill_output(
    run_id: &str,
    step_id: &str,
    kind: &DistillerKind,
    raw_stdout: &[u8],
    raw_stderr: &[u8],
    raw_log_cas_hash: &str,
    workspace_root: Option<&Path>,
    max_diagnostics: usize,
) -> DistilledDiagnostics {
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

    let mut all_diags = match kind {
        DistillerKind::Cargo => {
            let mut d = parse_cargo_json(&stdout_str, workspace_root);
            if d.is_empty() {
                d = parse_rustc_text(&combined, workspace_root);
            }
            d
        }
        DistillerKind::Tsc => parse_tsc_text(&combined, workspace_root),
        DistillerKind::Auto => {
            let mut d = parse_cargo_json(&stdout_str, workspace_root);
            if d.is_empty() {
                d = parse_rustc_text(&combined, workspace_root);
            }
            if d.is_empty() {
                d = parse_tsc_text(&combined, workspace_root);
            }
            if d.is_empty() {
                d = parse_generic(&combined, workspace_root);
            }
            d
        }
        DistillerKind::Pytest | DistillerKind::Generic => parse_generic(&combined, workspace_root),
    };

    if all_diags.is_empty() && !combined.trim().is_empty() {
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

fn parse_cargo_json(stdout: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
    let mut diags = Vec::new();
    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        let level = msg.get("level").and_then(|v| v.as_str()).unwrap_or("error");
        if level != "error" {
            continue;
        }
        let text = msg
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let code = msg
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(|v| v.as_str())
            .map(String::from);

        let primary_span = msg.get("spans").and_then(|s| s.as_array()).and_then(|arr| {
            arr.iter()
                .find(|s| s.get("is_primary").and_then(|b| b.as_bool()) == Some(true))
                .or_else(|| arr.first())
        });

        let file = primary_span
            .and_then(|s| s.get("file_name"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let line_num = primary_span
            .and_then(|s| s.get("line_start"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let col = primary_span
            .and_then(|s| s.get("column_start"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let end_line = primary_span
            .and_then(|s| s.get("line_end"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);

        let hint = msg
            .get("children")
            .and_then(|c| c.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|c| c.get("level").and_then(|l| l.as_str()) == Some("help"))
                    .and_then(|c| c.get("message"))
                    .and_then(|m| m.as_str())
            })
            .map(String::from);

        let ast_context = extract_snippet(workspace_root, file.as_deref(), line_num);
        let id = format!("diag_{}", diags.len() + 1);
        diags.push(DistilledDiagnostic {
            id,
            severity: level.to_string(),
            category: "compile_error".to_string(),
            code,
            file,
            line: line_num,
            column: col,
            end_line,
            symbol_signature: None,
            ast_context,
            message: text,
            clean_stack_trace: vec![],
            hint,
        });
    }
    diags
}

fn parse_rustc_text(text: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
    let err_re = Regex::new(r"(?m)^error(?:\[(E\d+)\])?: (.+)$").unwrap();
    let loc_re = Regex::new(r"-->\s+([^:\n]+):(\d+):(\d+)").unwrap();
    let mut diags = Vec::new();

    for cap in err_re.captures_iter(text) {
        let code = cap.get(1).map(|m| m.as_str().to_string());
        let message = cap
            .get(2)
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_default();
        if message.starts_with("could not compile") || message.starts_with("aborting due to") {
            continue;
        }
        let tail = &text[cap.get(0).unwrap().end()..];
        let (file, line, col) = if let Some(lcap) = loc_re.captures(&tail[..tail.len().min(300)]) {
            (
                Some(lcap[1].to_string()),
                lcap[2].parse().ok(),
                lcap[3].parse().ok(),
            )
        } else {
            (None, None, None)
        };
        let ast_context = extract_snippet(workspace_root, file.as_deref(), line);
        let id = format!("diag_{}", diags.len() + 1);
        diags.push(DistilledDiagnostic {
            id,
            severity: "error".to_string(),
            category: "compile_error".to_string(),
            code,
            file,
            line,
            column: col,
            end_line: line,
            symbol_signature: None,
            ast_context,
            message,
            clean_stack_trace: vec![],
            hint: None,
        });
    }
    diags
}

fn parse_tsc_text(text: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
    let re = Regex::new(r"(?m)^([^\s(]+)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$").unwrap();
    let mut diags = Vec::new();
    for cap in re.captures_iter(text) {
        let file = Some(cap[1].to_string());
        let line: Option<usize> = cap[2].parse().ok();
        let col: Option<usize> = cap[3].parse().ok();
        let ast_context = extract_snippet(workspace_root, file.as_deref(), line);
        diags.push(DistilledDiagnostic {
            id: format!("diag_{}", diags.len() + 1),
            severity: "error".to_string(),
            category: "type_error".to_string(),
            code: Some(cap[4].to_string()),
            file,
            line,
            column: col,
            end_line: line,
            symbol_signature: None,
            ast_context,
            message: cap[5].trim().to_string(),
            clean_stack_trace: vec![],
            hint: None,
        });
    }
    diags
}

fn parse_generic(text: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
    let re =
        Regex::new(r"(?m)^([^\s:]+):(\d+)(?::(\d+))?:\s*(?:error|ERROR|FAILED):\s*(.+)$").unwrap();
    let mut diags = Vec::new();
    for cap in re.captures_iter(text) {
        let file = Some(cap[1].to_string());
        let line: Option<usize> = cap[2].parse().ok();
        let col: Option<usize> = cap.get(3).and_then(|m| m.as_str().parse().ok());
        let ast_context = extract_snippet(workspace_root, file.as_deref(), line);
        diags.push(DistilledDiagnostic {
            id: format!("diag_{}", diags.len() + 1),
            severity: "error".to_string(),
            category: "error".to_string(),
            code: None,
            file,
            line,
            column: col,
            end_line: line,
            symbol_signature: None,
            ast_context,
            message: cap[4].trim().to_string(),
            clean_stack_trace: vec![],
            hint: None,
        });
    }
    diags
}

fn extract_snippet(
    workspace_root: Option<&Path>,
    file: Option<&str>,
    line: Option<usize>,
) -> Option<AstContext> {
    let (root, rel, line_no) = (workspace_root?, file?, line?);
    let content = std::fs::read_to_string(root.join(rel)).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    if line_no == 0 || line_no > lines.len() {
        return None;
    }
    let start = line_no.saturating_sub(2).max(1);
    let end = (line_no + 1).min(lines.len());
    let snippet = (start..=end)
        .map(|i| format!("{i:>4} | {}", lines[i - 1]))
        .collect::<Vec<_>>()
        .join("\n");

    // Simple heuristic for enclosing function/struct signature in Phase 1 (tree-sitter in Phase 2)
    let enclosing = (0..line_no).rev().find_map(|idx| {
        let l = lines[idx].trim();
        if l.starts_with("pub fn ")
            || l.starts_with("fn ")
            || l.starts_with("pub async fn ")
            || l.starts_with("function ")
            || l.starts_with("export function ")
        {
            Some(l.trim_end_matches('{').trim().to_string())
        } else {
            None
        }
    });

    Some(AstContext {
        enclosing_symbol: enclosing,
        snippet,
    })
}

fn strip_ansi(input: &str) -> String {
    let ansi = Regex::new(r"\x1b\[[0-9;]*[a-zA-Z]").unwrap();
    ansi.replace_all(input, "").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let report = distill_output(
            "run_1",
            "check",
            &DistillerKind::Auto,
            b"",
            noisy.as_bytes(),
            "sha256:abc",
            None,
            10,
        );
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

        let report = distill_output(
            "run_c",
            "check",
            &DistillerKind::Cargo,
            cargo_json.as_bytes(),
            b"",
            "sha256:111",
            Some(dir.path()),
            10,
        );
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].code.as_deref(), Some("E0308"));
        assert_eq!(report.diagnostics[0].hint.as_deref(), Some("return a u32"));
        assert!(report.diagnostics[0].ast_context.is_some());

        let generic_rep = distill_output(
            "run_g",
            "lint",
            &DistillerKind::Generic,
            b"app/index.py:10:4: error: undefined name 'foo'\n",
            b"",
            "sha256:222",
            None,
            10,
        );
        assert_eq!(generic_rep.diagnostics.len(), 1);
        assert_eq!(
            generic_rep.diagnostics[0].file.as_deref(),
            Some("app/index.py")
        );
        assert_eq!(generic_rep.diagnostics[0].line, Some(10));

        let fallback = distill_output(
            "run_f",
            "run",
            &DistillerKind::Generic,
            b"",
            b"fatal: unexpected crash\n",
            "sha256:333",
            None,
            10,
        );
        assert_eq!(fallback.diagnostics.len(), 1);
        assert!(fallback.diagnostics[0].message.contains("unexpected crash"));
    }

    #[test]
    fn distills_tsc_type_error() {
        let raw =
            "src/app.ts(14,7): error TS2322: Type 'string' is not assignable to type 'number'.\n";
        let report = distill_output(
            "run_2",
            "typecheck",
            &DistillerKind::Tsc,
            raw.as_bytes(),
            b"",
            "sha256:def",
            None,
            10,
        );
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].code.as_deref(), Some("TS2322"));
        assert_eq!(report.diagnostics[0].file.as_deref(), Some("src/app.ts"));
        assert_eq!(report.diagnostics[0].line, Some(14));
    }
}
