pub mod evals;
pub use evals::{EvalClient, EvalConfig, EvalVerdict, validate_eval_config};

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
const MAX_SARIF_RENDERED_MESSAGE_BYTES: usize = MAX_DIAG_MESSAGE_BYTES;

fn cap_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    if max_bytes <= 3 {
        let end = input.floor_char_boundary(max_bytes);
        return input.get(..end).unwrap_or("").to_string();
    }
    let end = input.floor_char_boundary(max_bytes - 3);
    format!("{}...", input.get(..end).unwrap_or(""))
}

fn cap_diagnostic_fields(diag: &mut DistilledDiagnostic) {
    diag.message = cap_utf8_bytes(&diag.message, MAX_DIAG_MESSAGE_BYTES);
    if let Some(hint) = diag.hint.as_mut() {
        *hint = cap_utf8_bytes(hint, MAX_DIAG_HINT_BYTES);
    }
    if let Some(sym) = diag.symbol_signature.as_mut() {
        *sym = cap_utf8_bytes(sym, MAX_DIAG_SYMBOL_BYTES);
    }
    if let Some(ctx) = diag.ast_context.as_mut() {
        ctx.snippet = cap_utf8_bytes(&ctx.snippet, MAX_DIAG_SNIPPET_BYTES);
        if let Some(enc) = ctx.enclosing_symbol.as_mut() {
            *enc = cap_utf8_bytes(enc, MAX_DIAG_SYMBOL_BYTES);
        }
    }
    for frame in &mut diag.clean_stack_trace {
        *frame = cap_utf8_bytes(frame, MAX_DIAG_STACK_FRAME_BYTES);
    }
}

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
    use std::sync::LazyLock;
    static ERR_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"(?m)^error(?:\[(E\d+)\])?: (.+)$"));
    static NEXT_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"(?m)^(?:error|warning)(?:\[[^\]]+\])?:")
    });
    static LOC_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"-->\s+([^:\n]+):(\d+):(\d+)"));
    let mut diags = Vec::new();

    for cap in ERR_RE.captures_iter(text) {
        let code = cap.get(1).map(|m| m.as_str().to_string());
        let message = cap
            .get(2)
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_default();
        if message.starts_with("could not compile") || message.starts_with("aborting due to") {
            continue;
        }
        let tail = cap
            .get(0)
            .and_then(|m| text.get(m.end()..))
            .unwrap_or_default();
        let block_end = NEXT_BLOCK_RE.find(tail).map_or(tail.len(), |m| m.start());
        let search_end = tail.floor_char_boundary(block_end.min(300));
        let (file, line, col) =
            if let Some(lcap) = LOC_RE.captures(tail.get(..search_end).unwrap_or(tail)) {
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
    use std::sync::LazyLock;
    static CLASSIC_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^([^\s(]+)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$")
    });
    static PRETTY_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^([^\s:]+):(\d+):(\d+)\s+-\s+error\s+(TS\d+):\s+(.+)$")
    });
    let mut diags = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let Some(cap) = CLASSIC_RE
            .captures(line)
            .or_else(|| PRETTY_RE.captures(line))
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
    let frame_line = lines.get(frame_idx).copied().unwrap_or_default();
    let mut frame_indent = frame_line.len() - frame_line.trim_start().len();
    let end = (frame_idx + 128).min(lines.len());
    for raw in lines
        .get((frame_idx + 1).min(lines.len())..end)
        .unwrap_or_default()
    {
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
    use std::sync::LazyLock;

    let lines: Vec<&str> = text.lines().collect();
    static PYTEST_FRAME_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^([^\s:]+\.py):(\d+):\s*([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure))(?::\s*(.+))?$",
        )
    });
    static PY_LINT_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^([^\s:]+\.pyi?):(\d+)(?::(\d+))?:\s*([A-Z]+\d+|error):?\s+(.+)$"
        )
    });
    static TRACEBACK_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r#"^File "([^"]+\.py)", line (\d+)(?:, in ([A-Za-z0-9_<>.]+))?"#
        )
    });
    static EXC_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^[A-Za-z_][A-Za-z0-9_.]*(?::(?:\s.*|$))?$")
    });
    let pytest_frame_re = &*PYTEST_FRAME_RE;
    let py_lint_re = &*PY_LINT_RE;
    let traceback_re = &*TRACEBACK_RE;
    let exc_line_re = &*EXC_LINE_RE;

    let mut diags = Vec::new();
    let mut seen: HashSet<(String, Option<usize>, String)> = HashSet::new();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(cap) = pytest_frame_re.captures(trimmed) {
            let file = cap[1].to_string();
            let line_no: Option<usize> = cap[2].parse().ok();
            let exc = cap[3].to_string();
            let inline_msg = cap.get(4).map(|m| m.as_str().trim().to_string());

            let e_lines: Vec<String> = lines
                .get(idx.saturating_sub(12)..idx)
                .unwrap_or_default()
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
                traceback_re,
                pytest_frame_re,
                exc_line_re,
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
    use std::sync::LazyLock;

    static RUN_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^===\s+(?:RUN|CONT|NAME)\s+(\S+)"));
    static PAUSE_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^===\s+PAUSE\s+(\S+)"));
    static PASS_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^---\s+(?:PASS|SKIP):\s+(\S+)"));
    static FAIL_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^---\s+FAIL:\s+(\S+)"));
    static GO_LOC_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^[ \t]*(?:\./)?([^\s:]+\.go):(\d+)(?::(\d+))?:\s*(.+)$")
    });
    let run_re = &*RUN_RE;
    let pause_re = &*PAUSE_RE;
    let pass_re = &*PASS_RE;
    let fail_re = &*FAIL_RE;
    let go_loc_re = &*GO_LOC_RE;

    let mut diags: Vec<DistilledDiagnostic> = Vec::new();
    let mut current_test: Option<String> = None;
    let mut active_tests: Vec<String> = Vec::new();
    let mut pending_by_test: HashMap<String, Vec<DistilledDiagnostic>> = HashMap::new();
    let mut failed_tests: HashSet<String> = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rcap) = run_re.captures(trimmed) {
            let name = rcap[1].to_string();
            active_tests.retain(|t| t != &name);
            active_tests.push(name.clone());
            current_test = Some(name);
            continue;
        }
        if let Some(pcap) = pause_re.captures(trimmed) {
            let name = pcap[1].to_string();
            active_tests.retain(|t| t != &name);
            if current_test.as_deref() == Some(name.as_str()) {
                current_test = active_tests.last().cloned();
            }
            continue;
        }
        if let Some(pcap) = pass_re.captures(trimmed) {
            let name = pcap[1].to_string();
            pending_by_test.remove(&name);
            active_tests.retain(|t| t != &name);
            if current_test.as_deref() == Some(name.as_str()) {
                current_test = active_tests.last().cloned();
            }
            continue;
        }
        if let Some(fcap) = fail_re.captures(trimmed) {
            let name = fcap[1].to_string();
            active_tests.retain(|t| t != &name);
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
            active_tests.clear();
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
                active_tests.clear();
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
    use std::sync::LazyLock;
    static GENERIC_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"(?m)^([^\s:]+):(\d+)(?::(\d+))?:\s*(?:error|ERROR|FAILED):\s*(.+)$"
        )
    });
    let mut diags = Vec::new();
    for cap in GENERIC_RE.captures_iter(text) {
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

/// Returns `true` when either stdout or stderr carries an OASIS SARIF 2.1.0 JSON payload.
pub fn is_sarif_payload(raw_stdout: &[u8], raw_stderr: &[u8]) -> bool {
    for raw in [raw_stdout, raw_stderr] {
        if raw.is_empty() {
            continue;
        }
        let clean = strip_ansi(&String::from_utf8_lossy(raw));
        if clean.contains("2.1.0")
            && clean.contains("\"runs\"")
            && extract_sarif_value(&clean).is_some()
        {
            return true;
        }
    }
    false
}

/// Parses an OASIS SARIF 2.1.0 JSON payload into distilled diagnostics.
pub fn parse_sarif_json(raw: &str) -> Vec<DistilledDiagnostic> {
    let clean = strip_ansi(raw);
    parse_sarif_json_in_workspace(&clean, None).unwrap_or_default()
}

fn is_sarif_2_1_0_obj(val: &serde_json::Value) -> bool {
    val.as_object().is_some_and(|obj| {
        obj.get("version").and_then(|v| v.as_str()) == Some("2.1.0")
            && obj.get("runs").and_then(|r| r.as_array()).is_some()
    })
}

fn extract_sarif_value(raw: &str) -> Option<serde_json::Value> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
            && is_sarif_2_1_0_obj(&val)
        {
            return Some(val);
        }
        if let Some(Ok(val)) = serde_json::Deserializer::from_str(trimmed)
            .into_iter::<serde_json::Value>()
            .next()
            && is_sarif_2_1_0_obj(&val)
        {
            return Some(val);
        }
    }

    let mut offset = 0usize;
    let mut candidates = 0usize;
    for line in raw.split_inclusive('\n') {
        let trimmed_line = line.trim_start();
        let leading_ws = line.len() - trimmed_line.len();
        if trimmed_line.starts_with('{') {
            candidates += 1;
            if candidates > 32 {
                break;
            }
            if let Some(Ok(val)) = serde_json::Deserializer::from_str(
                raw.get(offset + leading_ws..).unwrap_or_default(),
            )
            .into_iter::<serde_json::Value>()
            .next()
                && is_sarif_2_1_0_obj(&val)
            {
                return Some(val);
            }
        }
        offset += line.len();
    }
    None
}

fn parse_sarif_json_in_workspace(
    raw: &str,
    workspace_root: Option<&Path>,
) -> Option<Vec<DistilledDiagnostic>> {
    let root = extract_sarif_value(raw)?;
    let runs = root.get("runs")?.as_array()?;
    let mut diags = Vec::new();

    for run in runs {
        let driver_rules = run
            .pointer("/tool/driver/rules")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let extensions = run
            .pointer("/tool/extensions")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let global_msgs = run.pointer("/tool/driver/globalMessageStrings");
        let taxonomies = run
            .get("taxonomies")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let uri_bases = collect_sarif_uri_bases(run);

        let Some(results) = run.get("results").and_then(|v| v.as_array()) else {
            continue;
        };

        for result in results {
            let kind = result
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("fail");
            if matches!(kind, "pass" | "notApplicable") || is_sarif_result_suppressed(result) {
                continue;
            }

            let rule = resolve_sarif_rule(result, driver_rules, extensions);
            let code = result
                .get("ruleId")
                .and_then(|v| v.as_str())
                .or_else(|| result.pointer("/rule/id").and_then(|v| v.as_str()))
                .or_else(|| rule.and_then(|r| r.get("id")).and_then(|v| v.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);

            let severity = map_sarif_severity(result, rule, kind);
            let message = extract_sarif_message(result, rule, global_msgs, code.as_deref());
            let loc = extract_sarif_location(result, &uri_bases, workspace_root);
            let ws_ctx = extract_snippet(workspace_root, loc.file.as_deref(), loc.line);
            let enclosing = loc
                .symbol_signature
                .clone()
                .or_else(|| ws_ctx.as_ref().and_then(|c| c.enclosing_symbol.clone()));
            let ast_context = if let Some(snip) = loc.snippet {
                Some(AstContext {
                    enclosing_symbol: enclosing.clone(),
                    snippet: snip,
                })
            } else {
                ws_ctx.map(|mut ctx| {
                    if ctx.enclosing_symbol.is_none() {
                        ctx.enclosing_symbol = enclosing.clone();
                    }
                    ctx
                })
            };

            let (hint, is_security) = extract_sarif_hint_and_security(result, rule, taxonomies);
            let clean_stack_trace = extract_sarif_code_flow(result, &uri_bases, workspace_root);

            diags.push(DistilledDiagnostic {
                id: String::new(),
                severity: severity.to_string(),
                category: if is_security {
                    "security".to_string()
                } else {
                    "sarif".to_string()
                },
                code,
                file: loc.file,
                line: loc.line,
                column: loc.column,
                end_line: loc.end_line,
                symbol_signature: enclosing,
                ast_context,
                message,
                clean_stack_trace,
                hint,
            });
        }
    }

    diags.sort_by_key(|d| match d.severity.as_str() {
        "error" => 0u8,
        "warning" => 1u8,
        _ => 2u8,
    });
    for (idx, d) in diags.iter_mut().enumerate() {
        d.id = format!("diag_{}", idx + 1);
        cap_diagnostic_fields(d);
    }

    Some(diags)
}

fn collect_sarif_uri_bases(run: &serde_json::Value) -> HashMap<String, String> {
    let mut bases = HashMap::new();
    if let Some(obj) = run.get("originalUriBaseIds").and_then(|v| v.as_object()) {
        for (key, val) in obj {
            if let Some(uri) = val.get("uri").and_then(|v| v.as_str()) {
                bases.insert(key.clone(), uri.to_string());
            }
        }
    }
    bases
}

fn is_sarif_result_suppressed(result: &serde_json::Value) -> bool {
    result
        .get("suppressions")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|s| s.get("status").and_then(|v| v.as_str()) != Some("rejected"))
        })
}

fn resolve_sarif_rule<'a>(
    result: &serde_json::Value,
    driver_rules: &'a [serde_json::Value],
    extensions: &'a [serde_json::Value],
) -> Option<&'a serde_json::Value> {
    let tc_idx = result
        .pointer("/rule/toolComponent/index")
        .and_then(|v| v.as_i64());
    let rule_idx = result
        .pointer("/rule/index")
        .and_then(|v| v.as_u64())
        .or_else(|| result.get("ruleIndex").and_then(|v| v.as_u64()));

    if let Some(idx) = rule_idx {
        let idx = idx as usize;
        if let Some(tc) = tc_idx
            && tc >= 0
        {
            if let Some(found) = extensions
                .get(tc as usize)
                .and_then(|e| e.get("rules"))
                .and_then(|r| r.as_array())
                .and_then(|arr| arr.get(idx))
            {
                return Some(found);
            }
        } else if let Some(found) = driver_rules.get(idx) {
            return Some(found);
        }
    }

    let rule_id = result
        .get("ruleId")
        .and_then(|v| v.as_str())
        .or_else(|| result.pointer("/rule/id").and_then(|v| v.as_str()))?;

    driver_rules
        .iter()
        .find(|r| r.get("id").and_then(|v| v.as_str()) == Some(rule_id))
        .or_else(|| {
            extensions.iter().find_map(|ext| {
                ext.get("rules").and_then(|r| r.as_array()).and_then(|arr| {
                    arr.iter()
                        .find(|r| r.get("id").and_then(|v| v.as_str()) == Some(rule_id))
                })
            })
        })
}

fn map_sarif_severity(
    result: &serde_json::Value,
    rule: Option<&serde_json::Value>,
    kind: &str,
) -> &'static str {
    let raw_level = result
        .get("level")
        .and_then(|v| v.as_str())
        .or_else(|| {
            rule.and_then(|r| r.pointer("/defaultConfiguration/level"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or(if kind == "fail" { "warning" } else { "note" });

    match raw_level.trim().to_ascii_lowercase().as_str() {
        "error" => "error",
        "warning" => "warning",
        "note" | "none" | "info" => "notice",
        _ => "warning",
    }
}

fn extract_sarif_message(
    result: &serde_json::Value,
    rule: Option<&serde_json::Value>,
    global_msgs: Option<&serde_json::Value>,
    rule_id: Option<&str>,
) -> String {
    if let Some(msg) = result.get("message") {
        if let Some(text) = msg
            .get("text")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return text.to_string();
        }
        if let Some(md) = msg
            .get("markdown")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return md.to_string();
        }
        if let Some(msg_id) = msg.get("id").and_then(|v| v.as_str()) {
            let tmpl = rule
                .and_then(|r| r.get("messageStrings"))
                .and_then(|ms| ms.get(msg_id))
                .or_else(|| global_msgs.and_then(|gm| gm.get(msg_id)))
                .and_then(|entry| {
                    entry
                        .get("text")
                        .and_then(|v| v.as_str())
                        .or_else(|| entry.get("markdown").and_then(|v| v.as_str()))
                });
            if let Some(template) = tmpl {
                let rendered = match msg.get("arguments").and_then(|v| v.as_array()) {
                    Some(args) => render_sarif_message(template, args),
                    None => template.to_string(),
                };
                let trimmed = rendered.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }

    rule.and_then(|r| r.pointer("/shortDescription/text"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            rule.and_then(|r| r.pointer("/fullDescription/text"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| rule.and_then(|r| r.get("name")).and_then(|v| v.as_str()))
        .or(rule_id)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SARIF finding")
        .to_string()
}

fn push_capped_fragment(out: &mut String, s: &str, max_bytes: usize) -> bool {
    if out.len() >= max_bytes {
        return true;
    }
    let remaining = max_bytes - out.len();
    if s.len() <= remaining {
        out.push_str(s);
        false
    } else {
        let end = s.floor_char_boundary(remaining);
        out.push_str(s.get(..end).unwrap_or(""));
        true
    }
}

fn render_sarif_message(template: &str, args: &[serde_json::Value]) -> String {
    let mut out = String::with_capacity(template.len().min(MAX_SARIF_RENDERED_MESSAGE_BYTES));
    let mut rest = template;
    let mut truncated = false;
    while let Some((before, after_open)) = rest.split_once('{') {
        if push_capped_fragment(&mut out, before, MAX_SARIF_RENDERED_MESSAGE_BYTES) {
            truncated = true;
            break;
        }
        if let Some((inside, after_close)) = after_open.split_once('}')
            && !inside.is_empty()
            && inside.bytes().all(|b| b.is_ascii_digit())
            && let Ok(idx) = inside.parse::<usize>()
            && let Some(arg_s) = args.get(idx).and_then(|v| v.as_str())
        {
            if push_capped_fragment(&mut out, arg_s, MAX_SARIF_RENDERED_MESSAGE_BYTES) {
                truncated = true;
                break;
            }
            rest = after_close;
        } else {
            if push_capped_fragment(&mut out, "{", MAX_SARIF_RENDERED_MESSAGE_BYTES) {
                truncated = true;
                break;
            }
            rest = after_open;
        }
    }
    if !truncated && push_capped_fragment(&mut out, rest, MAX_SARIF_RENDERED_MESSAGE_BYTES) {
        truncated = true;
    }
    if truncated {
        cap_utf8_bytes(&format!("{out}..."), MAX_SARIF_RENDERED_MESSAGE_BYTES)
    } else {
        out
    }
}

struct SarifLocation {
    file: Option<String>,
    line: Option<usize>,
    column: Option<usize>,
    end_line: Option<usize>,
    symbol_signature: Option<String>,
    snippet: Option<String>,
}

fn extract_sarif_location(
    result: &serde_json::Value,
    uri_bases: &HashMap<String, String>,
    workspace_root: Option<&Path>,
) -> SarifLocation {
    let locations = result.get("locations").and_then(|v| v.as_array());
    let primary = locations.and_then(|arr| {
        arr.iter()
            .find(|l| l.get("physicalLocation").is_some())
            .or_else(|| arr.first())
    });

    let symbol_signature = primary
        .and_then(|l| l.get("logicalLocations"))
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|ll| {
            ll.get("fullyQualifiedName")
                .and_then(|v| v.as_str())
                .or_else(|| ll.get("decoratedName").and_then(|v| v.as_str()))
                .or_else(|| ll.get("name").and_then(|v| v.as_str()))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let Some(phys) = primary.and_then(|l| l.get("physicalLocation")) else {
        return SarifLocation {
            file: None,
            line: None,
            column: None,
            end_line: None,
            symbol_signature,
            snippet: None,
        };
    };

    let artifact = phys.get("artifactLocation");
    let raw_uri = artifact.and_then(|a| a.get("uri")).and_then(|v| v.as_str());
    let uri_base_id = artifact
        .and_then(|a| a.get("uriBaseId"))
        .and_then(|v| v.as_str());
    let file = raw_uri.and_then(|u| normalize_sarif_uri(u, uri_base_id, uri_bases, workspace_root));

    let region = phys.get("region");
    let line = region
        .and_then(|r| r.get("startLine"))
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .map(|n| n as usize);
    let column = region
        .and_then(|r| r.get("startColumn"))
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .map(|n| n as usize);
    let end_line = region
        .and_then(|r| r.get("endLine"))
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .map(|n| {
            let e = n as usize;
            line.map_or(e, |s| e.max(s))
        })
        .or(line);

    let snippet = region
        .and_then(|r| r.pointer("/snippet/text"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            phys.pointer("/contextRegion/snippet/text")
                .and_then(|v| v.as_str())
        })
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
        .filter(|s| !s.trim().is_empty());

    SarifLocation {
        file,
        line,
        column,
        end_line,
        symbol_signature,
        snippet,
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_path(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(cur) = bytes.get(i).copied() {
        if cur == b'%'
            && let (Some(b1), Some(b2)) = (bytes.get(i + 1).copied(), bytes.get(i + 2).copied())
            && let (Some(hi), Some(lo)) = (hex_val(b1), hex_val(b2))
        {
            let b = (hi << 4) | lo;
            if b == 0 {
                return None;
            }
            out.push(b);
            i += 3;
            continue;
        }
        if cur == 0 {
            return None;
        }
        out.push(cur);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn strip_file_scheme(raw: &str) -> (&str, bool) {
    if let Some(prefix) = raw.get(..7)
        && prefix.eq_ignore_ascii_case("file://")
    {
        let rest = raw.get(7..).unwrap_or_default();
        if let Some(host) = rest.get(..9)
            && host.eq_ignore_ascii_case("localhost")
        {
            let after_host = rest.get(9..).unwrap_or_default();
            if after_host.is_empty() || after_host.starts_with('/') {
                return (after_host, true);
            }
        }
        (rest, true)
    } else {
        (raw, false)
    }
}

use sumex_diff::has_windows_drive_prefix;

fn normalize_sarif_uri(
    raw: &str,
    uri_base_id: Option<&str>,
    uri_bases: &HashMap<String, String>,
    workspace_root: Option<&Path>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    if trimmed.contains("://") && !strip_file_scheme(trimmed).1 {
        return None;
    }

    let (after_scheme, _had_file_scheme) = strip_file_scheme(trimmed);
    let mut decoded = percent_decode_path(after_scheme)?;
    if decoded.is_empty() || decoded.contains('\0') {
        return None;
    }

    if let Some(root) = workspace_root {
        let p = Path::new(&decoded);
        if let Ok(rel) = p.strip_prefix(root) {
            decoded = rel.to_string_lossy().into_owned();
        } else if let Ok(canon_root) = std::fs::canonicalize(root)
            && let Ok(rel) = p.strip_prefix(&canon_root)
        {
            decoded = rel.to_string_lossy().into_owned();
        }
    }

    if decoded.starts_with('/')
        && let Some(base_uri) = uri_base_id.and_then(|id| uri_bases.get(id))
    {
        let (base_after, _) = strip_file_scheme(base_uri.trim());
        if let Some(base_decoded) = percent_decode_path(base_after) {
            let base_clean = base_decoded.trim_end_matches('/');
            if !base_clean.is_empty()
                && let Some(rest) = decoded.strip_prefix(base_clean)
                && (rest.is_empty() || rest.starts_with('/'))
            {
                decoded = rest.trim_start_matches('/').to_string();
            }
        }
    }

    let candidate = if decoded.starts_with('/') {
        return None;
    } else {
        decoded.as_str()
    };

    if candidate.is_empty() || candidate.starts_with('\\') || has_windows_drive_prefix(candidate) {
        return None;
    }

    let mut segments = Vec::new();
    for seg in candidate.split(['/', '\\']) {
        if seg == ".." {
            return None;
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

fn normalize_cwe_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find("cwe-") {
        let digits: String = trimmed
            .get(idx + 4..)
            .unwrap_or_default()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            return Some(format!("CWE-{digits}"));
        }
    }
    if lower.starts_with("cwe:") {
        let digits: String = trimmed
            .get(4..)
            .unwrap_or_default()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            return Some(format!("CWE-{digits}"));
        }
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Some(format!("CWE-{trimmed}"));
    }
    None
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.contains(&item) {
        vec.push(item);
    }
}

struct SarifSecurityMetadata {
    cwes: Vec<String>,
    reachability: Option<String>,
    epss: Option<String>,
    kev: bool,
    security_severity: Option<String>,
    has_security_tag: bool,
}

impl SarifSecurityMetadata {
    fn new() -> Self {
        Self {
            cwes: Vec::new(),
            reachability: None,
            epss: None,
            kev: false,
            security_severity: None,
            has_security_tag: false,
        }
    }

    fn is_security(&self) -> bool {
        !self.cwes.is_empty()
            || self.reachability.is_some()
            || self.epss.is_some()
            || self.kev
            || self.security_severity.is_some()
            || self.has_security_tag
    }

    fn inspect_properties(&mut self, props: &serde_json::Value) {
        if let Some(cwe_val) = props.get("cwe").or_else(|| props.get("cwes")) {
            match cwe_val {
                serde_json::Value::String(s) => {
                    if let Some(c) = normalize_cwe_token(s) {
                        push_unique(&mut self.cwes, c);
                    }
                }
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str()
                            && let Some(c) = normalize_cwe_token(s)
                        {
                            push_unique(&mut self.cwes, c);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(tags) = props.get("tags").and_then(|v| v.as_array()) {
            for t in tags.iter().filter_map(|v| v.as_str()) {
                let lt = t.trim().to_ascii_lowercase();
                if lt.contains("security") {
                    self.has_security_tag = true;
                }
                if lt == "kev" || lt == "cisa-kev" || lt.ends_with("/kev") {
                    self.kev = true;
                }
                if let Some(c) = normalize_cwe_token(t) {
                    push_unique(&mut self.cwes, c);
                }
                if self.reachability.is_none()
                    && let Some(val) = lt.strip_prefix("reachability:")
                    && !val.is_empty()
                {
                    self.reachability = Some(val.to_string());
                }
            }
        }
        if self.reachability.is_none()
            && let Some(r_val) = props
                .get("reachability")
                .or_else(|| props.get("reachability_status"))
                .or_else(|| props.get("reachable"))
                .or_else(|| props.get("is_reachable"))
        {
            self.reachability = match r_val {
                serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                serde_json::Value::Bool(b) => {
                    Some(if *b { "reachable" } else { "unreachable" }.into())
                }
                serde_json::Value::Object(obj) => obj
                    .get("status")
                    .or_else(|| obj.get("state"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                _ => None,
            };
        }
        if self.epss.is_none()
            && let Some(e_val) = props
                .get("epss")
                .or_else(|| props.get("epss_score"))
                .or_else(|| props.get("epssScore"))
        {
            self.epss = match e_val {
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                serde_json::Value::Object(obj) => obj.get("score").and_then(|score| {
                    if let Some(n) = score.as_f64() {
                        Some(format!("{n}"))
                    } else {
                        score
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                    }
                }),
                _ => None,
            };
        }
        if !self.kev
            && let Some(k_val) = props
                .get("kev")
                .or_else(|| props.get("in_kev"))
                .or_else(|| props.get("inKev"))
                .or_else(|| props.get("cisa_kev"))
                .or_else(|| props.get("known_exploited"))
        {
            self.kev = match k_val {
                serde_json::Value::Bool(b) => *b,
                serde_json::Value::String(s) => {
                    let ls = s.trim().to_ascii_lowercase();
                    !ls.is_empty() && !matches!(ls.as_str(), "false" | "no" | "0" | "none")
                }
                serde_json::Value::Object(obj) => obj
                    .get("listed")
                    .or_else(|| obj.get("known_exploited"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                _ => false,
            };
        }
        if self.security_severity.is_none()
            && let Some(ss) = props
                .get("security-severity")
                .or_else(|| props.get("cvss"))
                .or_else(|| props.get("cvss_score"))
        {
            self.security_severity = match ss {
                serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            };
        }
    }

    fn inspect_taxon_ref(&mut self, tref: &serde_json::Value, taxonomies: &[serde_json::Value]) {
        let target = tref.get("target").unwrap_or(tref);
        let tc_name = target
            .pointer("/toolComponent/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let Some(id) = target.get("id").and_then(|v| v.as_str()) {
            if (tc_name.eq_ignore_ascii_case("CWE") || id.to_ascii_lowercase().contains("cwe"))
                && let Some(c) = normalize_cwe_token(id)
            {
                push_unique(&mut self.cwes, c);
            }
            return;
        }
        if let Some(idx) = target.get("index").and_then(|v| v.as_u64()) {
            let tc_idx = target
                .pointer("/toolComponent/index")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            if let Some(tax) = taxonomies.get(tc_idx) {
                let tax_name = tax.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(tid) = tax
                    .get("taxa")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.get(idx as usize))
                    .and_then(|t| t.get("id"))
                    .and_then(|v| v.as_str())
                    && (tax_name.eq_ignore_ascii_case("CWE")
                        || tid.to_ascii_lowercase().contains("cwe"))
                    && let Some(c) = normalize_cwe_token(tid)
                {
                    push_unique(&mut self.cwes, c);
                }
            }
        }
    }
}

fn extract_sarif_hint_and_security(
    result: &serde_json::Value,
    rule: Option<&serde_json::Value>,
    taxonomies: &[serde_json::Value],
) -> (Option<String>, bool) {
    let mut meta = SarifSecurityMetadata::new();

    if let Some(rp) = rule.and_then(|r| r.get("properties")) {
        meta.inspect_properties(rp);
    }
    if let Some(p) = result.get("properties") {
        meta.inspect_properties(p);
    }
    if let Some(taxa) = result.get("taxa").and_then(|v| v.as_array()) {
        for tref in taxa {
            meta.inspect_taxon_ref(tref, taxonomies);
        }
    }
    if let Some(rels) = rule
        .and_then(|r| r.get("relationships"))
        .and_then(|v| v.as_array())
    {
        for rel in rels {
            meta.inspect_taxon_ref(rel, taxonomies);
        }
    }

    let is_security = meta.is_security();

    let remediation = rule
        .and_then(|r| r.pointer("/help/text"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            rule.and_then(|r| r.pointer("/help/markdown"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            result
                .pointer("/fixes/0/description/text")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let help_uri = rule
        .and_then(|r| r.get("helpUri"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut meta_parts = Vec::new();
    if !meta.cwes.is_empty() {
        meta_parts.push(meta.cwes.join(", "));
    }
    if let Some(r) = meta.reachability {
        meta_parts.push(format!("reachability: {r}"));
    }
    if let Some(e) = meta.epss {
        meta_parts.push(format!("EPSS: {e}"));
    }
    if meta.kev {
        meta_parts.push("KEV: known exploited".to_string());
    }
    if let Some(ss) = meta.security_severity {
        meta_parts.push(format!("security-severity: {ss}"));
    }

    let hint = match (remediation, meta_parts.is_empty(), help_uri) {
        (Some(rem), false, _) => Some(format!("{rem} [{}]", meta_parts.join(" | "))),
        (Some(rem), true, _) => Some(rem.to_string()),
        (None, false, Some(uri)) => Some(format!("{} | Docs: {uri}", meta_parts.join(" | "))),
        (None, false, None) => Some(meta_parts.join(" | ")),
        (None, true, Some(uri)) => Some(format!("Docs: {uri}")),
        (None, true, None) => None,
    };

    (hint, is_security)
}

fn extract_sarif_code_flow(
    result: &serde_json::Value,
    uri_bases: &HashMap<String, String>,
    workspace_root: Option<&Path>,
) -> Vec<String> {
    let mut trace = Vec::new();
    let Some(tfl) = result
        .pointer("/codeFlows/0/threadFlows/0/locations")
        .and_then(|v| v.as_array())
    else {
        return trace;
    };
    for step in tfl.iter().take(5) {
        let loc = step.get("location").unwrap_or(step);
        let phys = loc.get("physicalLocation");
        let file = phys
            .and_then(|p| p.pointer("/artifactLocation/uri"))
            .and_then(|v| v.as_str())
            .and_then(|u| {
                let bid = phys
                    .and_then(|p| p.pointer("/artifactLocation/uriBaseId"))
                    .and_then(|v| v.as_str());
                normalize_sarif_uri(u, bid, uri_bases, workspace_root)
            });
        let line = phys
            .and_then(|p| p.pointer("/region/startLine"))
            .and_then(|v| v.as_u64())
            .filter(|&n| n > 0);
        let msg = loc
            .pointer("/message/text")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match (file, line, msg) {
            (Some(f), Some(l), Some(m)) => trace.push(format!("{f}:{l} ({m})")),
            (Some(f), Some(l), None) => trace.push(format!("{f}:{l}")),
            (Some(f), None, Some(m)) => trace.push(format!("{f} ({m})")),
            (_, _, Some(m)) => trace.push(m.to_string()),
            _ => {}
        }
    }
    trace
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
        .filter_map(|i| lines.get(i - 1).map(|line| format!("{i:>4} | {line}")))
        .collect::<Vec<_>>()
        .join("\n");

    // Simple heuristic for enclosing function/struct signature in Phase 1 (tree-sitter in Phase 2)
    let enclosing = (0..line_no).rev().find_map(|idx| {
        let l = lines.get(idx)?.trim();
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

pub fn strip_ansi(input: &str) -> String {
    const MAX_CSI_SEQ_LEN: usize = 128;
    const MAX_OSC_SEQ_LEN: usize = 512;

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{009B}' {
            let mut lookahead = chars.clone();
            let mut terminated = false;
            for _ in 0..MAX_CSI_SEQ_LEN {
                match lookahead.next() {
                    Some('@'..='~') => {
                        terminated = true;
                        break;
                    }
                    Some(' '..='?') => {}
                    _ => break,
                }
            }
            if terminated {
                chars = lookahead;
            }
            continue;
        }
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('[') => {
                chars.next();
                let mut lookahead = chars.clone();
                let mut terminated = false;
                for _ in 0..MAX_CSI_SEQ_LEN {
                    match lookahead.next() {
                        Some('@'..='~') => {
                            terminated = true;
                            break;
                        }
                        Some(' '..='?') => {}
                        _ => break,
                    }
                }
                if terminated {
                    chars = lookahead;
                }
            }
            Some(']' | 'P' | '_' | '^' | 'X') => {
                chars.next();
                let mut lookahead = chars.clone();
                let mut terminated = false;
                for _ in 0..MAX_OSC_SEQ_LEN {
                    match lookahead.next() {
                        Some('\x07') => {
                            terminated = true;
                            break;
                        }
                        Some('\x1b') => {
                            if lookahead.next() == Some('\\') {
                                terminated = true;
                            }
                            break;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
                if terminated {
                    chars = lookahead;
                }
            }
            Some('(' | ')' | '*' | '+' | '#' | '%') => {
                chars.next();
                if matches!(chars.peek(), Some(' '..='~')) {
                    chars.next();
                }
            }
            Some('0'..='~') => {
                chars.next();
            }
            _ => {}
        }
    }
    out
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
}
