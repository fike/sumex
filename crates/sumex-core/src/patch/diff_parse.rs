// SPDX-License-Identifier: Apache-2.0

use sumex_diff::{
    parse_diff_git_paths, parse_diff_header_path, strip_p1_prefix, visit_diff_header_lines,
};

/// Returns `true` if `diff` contains a binary diff header (`GIT binary patch` or
/// `Binary files ... and ... differ`) outside `@@ ... @@` hunk bodies.
pub fn contains_git_binary_patch(diff: &str) -> bool {
    let mut found = false;
    visit_diff_header_lines(diff, |line, _is_hunk| {
        if sumex_diff::is_binary_diff_header(line) {
            found = true;
            return std::ops::ControlFlow::Break(());
        }
        std::ops::ControlFlow::Continue(())
    });
    found
}

pub fn extract_touched_paths_from_diff(unified_diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut expect_plus_plus_plus = false;
    let mut pending_minus_path: Option<String> = None;
    let mut seen_any_hunk = false;

    visit_diff_header_lines(unified_diff, |line, is_hunk| {
        if is_hunk {
            expect_plus_plus_plus = false;
            pending_minus_path = None;
            seen_any_hunk = true;
            return std::ops::ControlFlow::Continue(());
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            expect_plus_plus_plus = false;
            pending_minus_path = None;
            paths.extend(parse_diff_git_paths(rest));
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            expect_plus_plus_plus = false;
            pending_minus_path = None;
            let p = parse_diff_header_path(rest);
            if !p.is_empty() {
                paths.push(p);
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            expect_plus_plus_plus = true;
            let raw_path = parse_diff_header_path(rest);
            pending_minus_path = strip_p1_prefix(&raw_path).map(str::to_string);
        } else if let Some(rest) = line.strip_prefix("+++ ")
            && (expect_plus_plus_plus || !seen_any_hunk)
        {
            if expect_plus_plus_plus && let Some(old_p) = pending_minus_path.take() {
                paths.push(old_p);
            }
            expect_plus_plus_plus = false;
            let raw_path = parse_diff_header_path(rest);
            if let Some(p) = strip_p1_prefix(&raw_path) {
                paths.push(p.to_string());
            }
        }
        std::ops::ControlFlow::Continue(())
    });
    paths
}
