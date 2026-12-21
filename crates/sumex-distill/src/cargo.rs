// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::extract_snippet;
use regex::Regex;
use std::path::Path;

pub(super) fn parse_cargo_json(
    stdout: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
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
        let symbol_signature = ast_context
            .as_ref()
            .and_then(|c| c.enclosing_symbol.clone());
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
            symbol_signature,
            ast_context,
            message: text,
            clean_stack_trace: vec![],
            hint,
        });
    }
    diags
}

pub(super) fn parse_rustc_text(
    text: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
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
        let symbol_signature = ast_context
            .as_ref()
            .and_then(|c| c.enclosing_symbol.clone());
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
            symbol_signature,
            ast_context,
            message,
            clean_stack_trace: vec![],
            hint: None,
        });
    }
    diags
}
