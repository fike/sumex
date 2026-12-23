// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::{extract_snippet, normalize_workspace_rel_path};
use regex::Regex;
use std::path::Path;

pub(super) fn parse_go_text(text: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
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
            let raw_file = &cap[1];
            let file = normalize_workspace_rel_path(raw_file, workspace_root);
            let is_test_file = raw_file.ends_with("_test.go");
            let line_no: Option<usize> = cap[2].parse().ok();
            let col: Option<usize> = cap.get(3).and_then(|m| m.as_str().parse().ok());
            let message = cap[4].trim().to_string();
            let is_compile_error =
                col.is_some() || (!line.starts_with([' ', '\t']) && !is_test_file);
            let ast_context = extract_snippet(workspace_root, file.as_deref(), line_no);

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
                    file,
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
                    file,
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
                let is_test = is_test_file && line.starts_with([' ', '\t']);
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
                    file,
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
