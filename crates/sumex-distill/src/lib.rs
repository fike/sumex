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
        DistillerKind::Pytest => parse_pytest_text(&combined, workspace_root),
        DistillerKind::Go => parse_go_text(&combined, workspace_root),
        DistillerKind::Generic => parse_generic(&combined, workspace_root),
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
        let trimmed_text = text.trim();
        if trimmed_text.starts_with("could not compile")
            || trimmed_text.starts_with("aborting due to")
        {
            continue;
        }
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
    let next_block_re = Regex::new(r"(?m)^(?:error|warning)(?:\[[^\]]+\])?:").unwrap();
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
        let block_end = next_block_re.find(tail).map_or(tail.len(), |m| m.start());
        let search_end = tail.floor_char_boundary(block_end.min(300));
        let (file, line, col) = if let Some(lcap) = loc_re.captures(&tail[..search_end]) {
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
    let classic_re = Regex::new(r"^([^\s(]+)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$").unwrap();
    let pretty_re = Regex::new(r"^([^\s:]+):(\d+):(\d+)\s+-\s+error\s+(TS\d+):\s+(.+)$").unwrap();
    let mut diags = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let Some(cap) = classic_re
            .captures(line)
            .or_else(|| pretty_re.captures(line))
        else {
            continue;
        };
        let file = Some(cap[1].to_string());
        let line_no: Option<usize> = cap[2].parse().ok();
        let col: Option<usize> = cap[3].parse().ok();
        let ast_context = extract_snippet(workspace_root, file.as_deref(), line_no);
        diags.push(DistilledDiagnostic {
            id: format!("diag_{}", diags.len() + 1),
            severity: "error".to_string(),
            category: "type_error".to_string(),
            code: Some(cap[4].to_string()),
            file,
            line: line_no,
            column: col,
            end_line: line_no,
            symbol_signature: None,
            ast_context,
            message: cap[5].trim().to_string(),
            clean_stack_trace: vec![],
            hint: None,
        });
    }
    diags
}

fn is_caret_tilde_line(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.chars().all(|c| c == '^' || c == '~' || c == ' ')
        && (t.contains('^') || t.contains('~'))
}

fn extract_traceback_exception(
    lines: &[&str],
    frame_idx: usize,
    traceback_re: &Regex,
    pytest_frame_re: &Regex,
    exc_line_re: &Regex,
) -> String {
    let mut frame_indent = lines[frame_idx].len() - lines[frame_idx].trim_start().len();
    let end = (frame_idx + 128).min(lines.len());
    for raw in &lines[(frame_idx + 1).min(lines.len())..end] {
        let t = raw.trim();
        if t.is_empty() {
            break;
        }
        let indent = raw.len() - raw.trim_start().len();
        if traceback_re.is_match(t) {
            frame_indent = indent;
            continue;
        }
        if is_caret_tilde_line(t) || indent > frame_indent {
            continue;
        }
        if t.starts_with("Traceback (")
            || t.starts_with("During handling")
            || t.starts_with("The above exception")
            || t.starts_with("___")
            || t.starts_with("===")
            || t.starts_with("--- ")
        {
            break;
        }
        if !pytest_frame_re.is_match(t) && exc_line_re.is_match(t) {
            return t.to_string();
        }
        break;
    }
    "Traceback failure".to_string()
}

fn parse_pytest_text(text: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
    use std::collections::HashSet;

    let lines: Vec<&str> = text.lines().collect();
    let pytest_frame_re = Regex::new(
        r"^([^\s:]+\.py):(\d+):\s*([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure))(?::\s*(.+))?$",
    )
    .unwrap();
    let py_lint_re =
        Regex::new(r"^([^\s:]+\.pyi?):(\d+)(?::(\d+))?:\s*([A-Z]+\d+|error):?\s+(.+)$").unwrap();
    let traceback_re =
        Regex::new(r#"^File "([^"]+\.py)", line (\d+)(?:, in ([A-Za-z0-9_<>.]+))?"#).unwrap();
    let exc_line_re = Regex::new(r"^[A-Za-z_][A-Za-z0-9_.]*(?::(?:\s.*|$))?$").unwrap();

    let mut diags = Vec::new();
    let mut seen: HashSet<(String, Option<usize>, String)> = HashSet::new();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(cap) = pytest_frame_re.captures(trimmed) {
            let file = cap[1].to_string();
            let line_no: Option<usize> = cap[2].parse().ok();
            let exc = cap[3].to_string();
            let inline_msg = cap.get(4).map(|m| m.as_str().trim().to_string());

            let e_lines: Vec<String> = lines[idx.saturating_sub(12)..idx]
                .iter()
                .rev()
                .take_while(|l| {
                    let lt = l.trim();
                    !lt.starts_with("___") && !pytest_frame_re.is_match(lt)
                })
                .filter_map(|l| l.strip_prefix("E   ").map(|rest| rest.trim().to_string()))
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();

            let message = if !e_lines.is_empty() {
                e_lines.join(" | ")
            } else {
                inline_msg.unwrap_or_else(|| exc.clone())
            };

            if seen.insert((file.clone(), line_no, message.clone())) {
                let ast_context = extract_snippet(workspace_root, Some(&file), line_no);
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "test_failure".to_string(),
                    code: Some(exc),
                    file: Some(file),
                    line: line_no,
                    column: None,
                    end_line: line_no,
                    symbol_signature: ast_context
                        .as_ref()
                        .and_then(|c| c.enclosing_symbol.clone()),
                    ast_context,
                    message,
                    clean_stack_trace: vec![],
                    hint: None,
                });
            }
            continue;
        }

        if let Some(cap) = py_lint_re.captures(trimmed) {
            let file = cap[1].to_string();
            let line_no: Option<usize> = cap[2].parse().ok();
            let col: Option<usize> = cap.get(3).and_then(|m| m.as_str().parse().ok());
            let code = cap[4].to_string();
            let message = cap[5].trim().to_string();
            if seen.insert((file.clone(), line_no, message.clone())) {
                let ast_context = extract_snippet(workspace_root, Some(&file), line_no);
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "lint_error".to_string(),
                    code: Some(code),
                    file: Some(file),
                    line: line_no,
                    column: col,
                    end_line: line_no,
                    symbol_signature: ast_context
                        .as_ref()
                        .and_then(|c| c.enclosing_symbol.clone()),
                    ast_context,
                    message,
                    clean_stack_trace: vec![],
                    hint: None,
                });
            }
            continue;
        }

        if let Some(cap) = traceback_re.captures(trimmed) {
            let file = cap[1].to_string();
            let line_no: Option<usize> = cap[2].parse().ok();
            let func_name = cap.get(3).map(|m| m.as_str().to_string());
            let exc_line = extract_traceback_exception(
                &lines,
                idx,
                &traceback_re,
                &pytest_frame_re,
                &exc_line_re,
            );
            if seen.insert((file.clone(), line_no, exc_line.clone())) {
                let ast_context = extract_snippet(workspace_root, Some(&file), line_no);
                let sym = func_name.or_else(|| {
                    ast_context
                        .as_ref()
                        .and_then(|c| c.enclosing_symbol.clone())
                });
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "runtime_error".to_string(),
                    code: None,
                    file: Some(file),
                    line: line_no,
                    column: None,
                    end_line: line_no,
                    symbol_signature: sym,
                    ast_context,
                    message: exc_line,
                    clean_stack_trace: vec![],
                    hint: None,
                });
            }
        }
    }

    diags
}

fn parse_go_text(text: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
    use std::collections::{HashMap, HashSet};

    let run_re = Regex::new(r"^===\s+(?:RUN|CONT)\s+([A-Za-z0-9_./-]+)").unwrap();
    let pause_re = Regex::new(r"^===\s+PAUSE\s+([A-Za-z0-9_./-]+)").unwrap();
    let pass_re = Regex::new(r"^---\s+(?:PASS|SKIP):\s+([A-Za-z0-9_./-]+)").unwrap();
    let fail_re = Regex::new(r"^---\s+FAIL:\s+([A-Za-z0-9_./-]+)").unwrap();
    let go_loc_re = Regex::new(r"^[ \t]*(?:\./)?([^\s:]+\.go):(\d+)(?::(\d+))?:\s*(.+)$").unwrap();

    let mut diags: Vec<DistilledDiagnostic> = Vec::new();
    let mut current_test: Option<String> = None;
    let mut pending_by_test: HashMap<String, Vec<DistilledDiagnostic>> = HashMap::new();
    let mut failed_tests: HashSet<String> = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rcap) = run_re.captures(trimmed) {
            current_test = Some(rcap[1].to_string());
            continue;
        }
        if pause_re.is_match(trimmed) {
            current_test = None;
            continue;
        }
        if let Some(pcap) = pass_re.captures(trimmed) {
            pending_by_test.remove(&pcap[1]);
            current_test = None;
            continue;
        }
        if let Some(fcap) = fail_re.captures(trimmed) {
            let name = fcap[1].to_string();
            failed_tests.insert(name.clone());
            if let Some(buffered) = pending_by_test.remove(&name) {
                for mut d in buffered {
                    d.id = format!("diag_{}", diags.len() + 1);
                    diags.push(d);
                }
            }
            current_test = Some(name);
            continue;
        }
        if trimmed.starts_with("FAIL\t")
            || trimmed == "FAIL"
            || trimmed == "PASS"
            || trimmed.starts_with("ok  \t")
            || trimmed.starts_with("# ")
        {
            current_test = None;
            continue;
        }
        if let Some(cap) = go_loc_re.captures(line) {
            let file = cap[1].to_string();
            let line_no: Option<usize> = cap[2].parse().ok();
            let col: Option<usize> = cap.get(3).and_then(|m| m.as_str().parse().ok());
            let message = cap[4].trim().to_string();
            let is_compile_error =
                col.is_some() || (!line.starts_with([' ', '\t']) && !file.ends_with("_test.go"));
            let ast_context = extract_snippet(workspace_root, Some(&file), line_no);

            if is_compile_error {
                current_test = None;
                let sym = ast_context
                    .as_ref()
                    .and_then(|c| c.enclosing_symbol.clone());
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "compile_error".to_string(),
                    code: None,
                    file: Some(file),
                    line: line_no,
                    column: col,
                    end_line: line_no,
                    symbol_signature: sym,
                    ast_context,
                    message,
                    clean_stack_trace: vec![],
                    hint: None,
                });
                continue;
            }

            if let Some(test_name) = current_test.clone() {
                let diag = DistilledDiagnostic {
                    id: String::new(),
                    severity: "error".to_string(),
                    category: "test_failure".to_string(),
                    code: None,
                    file: Some(file),
                    line: line_no,
                    column: col,
                    end_line: line_no,
                    symbol_signature: Some(test_name.clone()),
                    ast_context,
                    message,
                    clean_stack_trace: vec![],
                    hint: None,
                };
                if failed_tests.contains(&test_name) {
                    let mut d = diag;
                    d.id = format!("diag_{}", diags.len() + 1);
                    diags.push(d);
                } else {
                    pending_by_test.entry(test_name).or_default().push(diag);
                }
            } else {
                let is_test = file.ends_with("_test.go") && line.starts_with([' ', '\t']);
                let sym = ast_context
                    .as_ref()
                    .and_then(|c| c.enclosing_symbol.clone());
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: if is_test {
                        "test_failure".to_string()
                    } else {
                        "compile_error".to_string()
                    },
                    code: None,
                    file: Some(file),
                    line: line_no,
                    column: col,
                    end_line: line_no,
                    symbol_signature: sym,
                    ast_context,
                    message,
                    clean_stack_trace: vec![],
                    hint: None,
                });
            }
        }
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

const MAX_SNIPPET_FILE_BYTES: u64 = 2 * 1024 * 1024;

fn extract_snippet(
    workspace_root: Option<&Path>,
    file: Option<&str>,
    line: Option<usize>,
) -> Option<AstContext> {
    let (root, rel, line_no) = (workspace_root?, file?, line?);
    if rel.is_empty() || rel.contains('\0') {
        return None;
    }
    let rel_path = Path::new(rel);
    if !rel_path.components().all(|c| {
        matches!(
            c,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    }) {
        return None;
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon_file = std::fs::canonicalize(root.join(rel_path)).ok()?;
    if !canon_file.starts_with(&canon_root) || !canon_file.is_file() {
        return None;
    }
    let meta = std::fs::metadata(&canon_file).ok()?;
    if meta.len() > MAX_SNIPPET_FILE_BYTES {
        return None;
    }
    let content = std::fs::read_to_string(&canon_file).ok()?;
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
            || l.starts_with("def ")
            || l.starts_with("async def ")
            || l.starts_with("class ")
            || l.starts_with("func ")
        {
            Some(
                l.trim_end_matches('{')
                    .trim_end_matches(':')
                    .trim()
                    .to_string(),
            )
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
    // Strip OSC sequences (e.g. OSC 8 hyperlinks terminated by BEL or ST),
    // ECMA-48 CSI sequences (including private `?` and colon-delimited SGR),
    // and common 2-byte character-set/Fe ESC sequences.
    let ansi = Regex::new(r"(?s)\x1b\].*?(?:\x07|\x1b\\)|\x1b\[[0-9:;<=>?]*[ -/]*[@-~]").unwrap();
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

        let py_rep = distill_output(
            "run_py",
            "pytest",
            &DistillerKind::Pytest,
            noisy_py.as_bytes(),
            b"",
            "sha256:py",
            Some(dir.path()),
            10,
        );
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
        let go_rep = distill_output(
            "run_go",
            "gate",
            &DistillerKind::Go,
            go_log.as_bytes(),
            b"",
            "sha256:go",
            Some(dir.path()),
            10,
        );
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
        let auto_go = distill_output(
            "run_auto_go",
            "go",
            &DistillerKind::Auto,
            b"pkg/main.go:9:2: syntax error: unexpected newline\n",
            b"",
            "sha256:ago",
            None,
            10,
        );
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
            let rep = distill_output(
                "run_leak",
                "check",
                &DistillerKind::Cargo,
                cargo_json.as_bytes(),
                b"",
                "sha256:000",
                Some(&ws),
                10,
            );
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
        let rep_utf8 = distill_output(
            "run_utf8",
            "check",
            &DistillerKind::Cargo,
            b"",
            log_utf8.as_bytes(),
            "sha256:u",
            None,
            10,
        );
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
        let rep_scoped = distill_output(
            "run_scoped",
            "check",
            &DistillerKind::Cargo,
            b"",
            log_scoped.as_bytes(),
            "sha256:s",
            None,
            10,
        );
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
        let rep_json = distill_output(
            "run_json_noise",
            "check",
            &DistillerKind::Cargo,
            json_stream.as_bytes(),
            b"",
            "sha256:jn",
            None,
            10,
        );
        assert_eq!(rep_json.diagnostics.len(), 1);
        assert_eq!(rep_json.diagnostics[0].code.as_deref(), Some("E0425"));
    }

    #[test]
    fn auto_distiller_does_not_let_generic_error_hijack_tsc_pytest_or_go() {
        let tsc_with_wrapper = "\
src/app.ts:14:7 - error TS2322: Type 'string' is not assignable to type 'number'.\n\
error: Command failed with exit code 2\n";
        let rep_tsc = distill_output(
            "run_auto_tsc",
            "typecheck",
            &DistillerKind::Auto,
            tsc_with_wrapper.as_bytes(),
            b"",
            "sha256:atsc",
            None,
            10,
        );
        assert_eq!(rep_tsc.diagnostics.len(), 1);
        assert_eq!(rep_tsc.diagnostics[0].code.as_deref(), Some("TS2322"));
        assert_eq!(rep_tsc.diagnostics[0].file.as_deref(), Some("src/app.ts"));
        assert_eq!(rep_tsc.diagnostics[0].line, Some(14));
        assert_eq!(rep_tsc.diagnostics[0].column, Some(7));

        let pytest_with_wrapper = "\
tests/test_app.py:8: AssertionError: bad value\n\
error: Command failed with exit code 1\n";
        let rep_py = distill_output(
            "run_auto_py",
            "test",
            &DistillerKind::Auto,
            pytest_with_wrapper.as_bytes(),
            b"",
            "sha256:apy",
            None,
            10,
        );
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
        let rep_go = distill_output(
            "run_auto_go2",
            "build",
            &DistillerKind::Auto,
            go_with_wrapper.as_bytes(),
            b"",
            "sha256:ago2",
            None,
            10,
        );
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

        let rep = distill_output(
            "run_py_fixes",
            "python",
            &DistillerKind::Pytest,
            log.as_bytes(),
            b"",
            "sha256:pyf",
            None,
            10,
        );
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

        let rep = distill_output(
            "run_go_fixes",
            "go-test",
            &DistillerKind::Go,
            log.as_bytes(),
            b"",
            "sha256:gof",
            None,
            10,
        );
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
        let tsc_rep = distill_output(
            "run_tsc_mix",
            "tsc",
            &DistillerKind::Tsc,
            tsc_mixed.as_bytes(),
            b"",
            "sha256:tm",
            None,
            10,
        );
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
        let tb_rep = distill_output(
            "run_trunc",
            "pytest",
            &DistillerKind::Pytest,
            truncated_tb.as_bytes(),
            b"",
            "sha256:tr",
            None,
            10,
        );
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
        let go_rep = distill_output(
            "run_go_par",
            "go",
            &DistillerKind::Go,
            go_parallel.as_bytes(),
            b"",
            "sha256:gp",
            None,
            10,
        );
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

        let rep = distill_output(
            "run_ansi",
            "typecheck",
            &DistillerKind::Auto,
            raw.as_bytes(),
            b"",
            "sha256:ansi",
            None,
            10,
        );
        assert_eq!(rep.diagnostics.len(), 1);
        assert_eq!(rep.diagnostics[0].code.as_deref(), Some("TS2322"));
    }
}
