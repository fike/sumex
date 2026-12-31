// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::{extract_snippet, normalize_workspace_rel_path};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const MAX_STACK_FRAMES: usize = 5;
const MAX_WALK_DEPTH: usize = 12;
const MAX_WALK_ENTRIES: usize = 4096;

struct GoStackFrame {
    is_stdlib: bool,
    file: Option<String>,
    line: Option<usize>,
    formatted: String,
}

struct ActiveGoPanic {
    message: String,
    test_name: Option<String>,
    frames: Vec<GoStackFrame>,
    seen_first_goroutine_frames: bool,
    last_func_name: Option<String>,
}

fn is_go_stdlib_frame(file: Option<&str>) -> bool {
    match file {
        None => true,
        Some(path) => path.starts_with("runtime/") || path.starts_with("testing/"),
    }
}

fn extract_go_func_name(line: &str) -> Option<String> {
    let (before_paren, _) = line.trim().split_once('(')?;
    let sym = before_paren.trim();
    if sym.is_empty() || sym.contains(' ') || sym.starts_with("panic:") {
        return None;
    }
    let short = sym.rsplit('/').next().unwrap_or(sym);
    Some(short.to_string())
}

fn flush_go_panic(active: &mut Option<ActiveGoPanic>, diags: &mut Vec<DistilledDiagnostic>) {
    let Some(panic_state) = active.take() else {
        return;
    };
    let has_ws_frame = panic_state.frames.iter().any(|f| !f.is_stdlib);
    let selected: Vec<_> = panic_state
        .frames
        .iter()
        .filter(|f| !has_ws_frame || !f.is_stdlib)
        .take(MAX_STACK_FRAMES)
        .collect();
    let (file, line) = selected
        .first()
        .map_or((None, None), |f| (f.file.clone(), f.line));
    let clean_stack_trace = selected.into_iter().map(|f| f.formatted.clone()).collect();
    let category = if panic_state.test_name.is_some() {
        "test_failure"
    } else {
        "runtime_error"
    };
    diags.push(DistilledDiagnostic {
        id: format!("diag_{}", diags.len() + 1),
        severity: "error".to_string(),
        category: category.to_string(),
        code: Some("panic".to_string()),
        file,
        line,
        column: None,
        end_line: line,
        symbol_signature: panic_state.test_name,
        ast_context: None,
        message: panic_state.message,
        clean_stack_trace,
        hint: None,
    });
}

fn is_basename_go_file(path: &str) -> bool {
    !path.contains('/') && path.ends_with(".go")
}

fn is_existing_workspace_file(root: &Path, canon_root: &Path, rel: &str) -> bool {
    std::fs::canonicalize(root.join(rel)).is_ok_and(|p| p.starts_with(canon_root) && p.is_file())
}

fn resolve_via_import_path_suffix(
    import_path: &str,
    basename: &str,
    root: &Path,
    canon_root: &Path,
) -> Option<String> {
    let mut suffix = import_path;
    loop {
        let candidate = format!("{suffix}/{basename}");
        if let Some(norm) = normalize_workspace_rel_path(&candidate, Some(root))
            && is_existing_workspace_file(root, canon_root, &norm)
        {
            return Some(norm);
        }
        let Some((_, next)) = suffix.split_once('/') else {
            break;
        };
        suffix = next;
    }
    None
}

fn walk_go_files_bounded_with_limits(
    root: &Path,
    canon_root: &Path,
    max_depth: usize,
    max_entries: usize,
) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut seen_entries = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in read_dir.flatten() {
            seen_entries = seen_entries.saturating_add(1);
            if seen_entries > max_entries {
                return map;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if ft.is_dir() {
                if depth < max_depth
                    && !matches!(
                        name_str.as_ref(),
                        ".git" | "vendor" | "node_modules" | "target"
                    )
                {
                    stack.push((path, depth + 1));
                }
            } else if ft.is_file()
                && name_str.ends_with(".go")
                && let Ok(canon_file) = std::fs::canonicalize(&path)
                && canon_file.starts_with(canon_root)
                && let Ok(rel) = path.strip_prefix(root)
            {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                map.entry(name_str.into_owned()).or_default().push(rel_str);
            }
        }
    }
    for paths in map.values_mut() {
        paths.sort();
    }
    map
}

fn walk_go_files_bounded(root: &Path, canon_root: &Path) -> HashMap<String, Vec<String>> {
    walk_go_files_bounded_with_limits(root, canon_root, MAX_WALK_DEPTH, MAX_WALK_ENTRIES)
}

fn needs_subpackage_walk(diags: &[DistilledDiagnostic], root: &Path, canon_root: &Path) -> bool {
    diags.iter().any(|d| {
        d.file.as_deref().is_some_and(|f| {
            is_basename_go_file(f) && !is_existing_workspace_file(root, canon_root, f)
        })
    })
}

fn resolve_subpackage_go_files(diags: &mut [DistilledDiagnostic], workspace_root: Option<&Path>) {
    let (Some(root), Some(canon_root)) = (
        workspace_root,
        workspace_root.and_then(|r| std::fs::canonicalize(r).ok()),
    ) else {
        return;
    };
    if !needs_subpackage_walk(diags, root, &canon_root) {
        return;
    }
    let index = walk_go_files_bounded(root, &canon_root);
    for diag in diags {
        let Some(basename) = diag.file.as_deref() else {
            continue;
        };
        if !is_basename_go_file(basename) || is_existing_workspace_file(root, &canon_root, basename)
        {
            continue;
        }
        let Some(candidates) = index.get(basename) else {
            continue;
        };
        if candidates.len() == 1 {
            diag.file = candidates.first().cloned();
        } else if let Some(sig) = diag.symbol_signature.as_deref() {
            let root_test = sig.split('/').next().unwrap_or(sig);
            let needle = format!("func {root_test}(");
            let matched: Vec<&String> = candidates
                .iter()
                .filter(|rel| {
                    std::fs::read_to_string(root.join(rel.as_str()))
                        .is_ok_and(|src| src.contains(&needle))
                })
                .collect();
            if matched.len() == 1 {
                diag.file = matched.first().map(|s| (*s).clone());
            }
        }
    }
}

pub(super) fn parse_go_text(text: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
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
    static PANIC_HEADER_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^(?:panic|fatal error):\s*(.+)$"));
    static GO_PANIC_FRAME_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^[ \t]+(?:\./)?([^\s:]+\.go):(\d+)(?:\s+\+0x[0-9a-fA-F]+)?\s*$"
        )
    });

    let canon_root = workspace_root.and_then(|r| std::fs::canonicalize(r).ok());
    let mut diags: Vec<DistilledDiagnostic> = Vec::new();
    let mut current_test: Option<String> = None;
    let mut active_tests: Vec<String> = Vec::new();
    let mut pending_by_test: HashMap<String, Vec<DistilledDiagnostic>> = HashMap::new();
    let mut failed_tests: HashSet<String> = HashSet::new();
    let mut active_panic: Option<ActiveGoPanic> = None;
    let mut skipping_secondary_goroutines = false;
    let mut pkg_diag_start = 0usize;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rcap) = RUN_RE.captures(trimmed) {
            flush_go_panic(&mut active_panic, &mut diags);
            skipping_secondary_goroutines = false;
            let name = rcap[1].to_string();
            active_tests.retain(|t| t != &name);
            active_tests.push(name.clone());
            current_test = Some(name);
            continue;
        }
        if let Some(pcap) = PAUSE_RE.captures(trimmed) {
            let name = pcap[1].to_string();
            active_tests.retain(|t| t != &name);
            if current_test.as_deref() == Some(name.as_str()) {
                current_test = active_tests.last().cloned();
            }
            continue;
        }
        if let Some(pcap) = PASS_RE.captures(trimmed) {
            flush_go_panic(&mut active_panic, &mut diags);
            skipping_secondary_goroutines = false;
            let name = pcap[1].to_string();
            pending_by_test.remove(&name);
            active_tests.retain(|t| t != &name);
            if current_test.as_deref() == Some(name.as_str()) {
                current_test = active_tests.last().cloned();
            }
            continue;
        }
        if let Some(fcap) = FAIL_RE.captures(trimmed) {
            flush_go_panic(&mut active_panic, &mut diags);
            skipping_secondary_goroutines = false;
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
            || trimmed.starts_with("?   \t")
            || trimmed.starts_with("# ")
        {
            flush_go_panic(&mut active_panic, &mut diags);
            skipping_secondary_goroutines = false;
            if let Some(after_fail) = trimmed.strip_prefix("FAIL\t")
                && let Some(import_path) = after_fail.split_ascii_whitespace().next()
                && let (Some(root), Some(croot)) = (workspace_root, canon_root.as_deref())
                && let Some(slice) = diags.get_mut(pkg_diag_start..)
            {
                for diag in slice {
                    if let Some(fname) = diag.file.as_deref()
                        && is_basename_go_file(fname)
                        && !is_existing_workspace_file(root, croot, fname)
                        && let Some(resolved) =
                            resolve_via_import_path_suffix(import_path, fname, root, croot)
                    {
                        diag.file = Some(resolved);
                    }
                }
            }
            if trimmed.starts_with("FAIL\t")
                || trimmed.starts_with("ok  \t")
                || trimmed.starts_with("?   \t")
            {
                pkg_diag_start = diags.len();
            }
            current_test = None;
            active_tests.clear();
            continue;
        }
        if let Some(pcap) = PANIC_HEADER_RE.captures(trimmed) {
            skipping_secondary_goroutines = false;
            let msg = format!("panic: {}", pcap[1].trim());
            if let Some(existing) = active_panic.as_mut()
                && existing.frames.is_empty()
            {
                existing.message = msg;
            } else {
                flush_go_panic(&mut active_panic, &mut diags);
                active_panic = Some(ActiveGoPanic {
                    message: msg,
                    test_name: current_test.clone(),
                    frames: Vec::new(),
                    seen_first_goroutine_frames: false,
                    last_func_name: None,
                });
            }
            continue;
        }
        if let Some(state) = active_panic.as_mut() {
            if trimmed.starts_with("exit status ")
                || (trimmed.is_empty() && state.seen_first_goroutine_frames)
                || (trimmed.starts_with("goroutine ") && state.seen_first_goroutine_frames)
            {
                if trimmed.starts_with("goroutine ") && state.seen_first_goroutine_frames {
                    skipping_secondary_goroutines = true;
                }
                flush_go_panic(&mut active_panic, &mut diags);
                continue;
            }
            if let Some(fcap) = GO_PANIC_FRAME_RE.captures(line) {
                let raw_file = &fcap[1];
                let file = normalize_workspace_rel_path(raw_file, workspace_root);
                let line_no: Option<usize> = fcap[2].parse().ok();
                let is_stdlib = is_go_stdlib_frame(file.as_deref());
                let display_path = file.as_deref().unwrap_or(raw_file);
                let formatted = match (state.last_func_name.take(), line_no) {
                    (Some(sym), Some(l)) => format!("{display_path}:{l} ({sym})"),
                    (None, Some(l)) => format!("{display_path}:{l}"),
                    _ => display_path.to_string(),
                };
                state.frames.push(GoStackFrame {
                    is_stdlib,
                    file,
                    line: line_no,
                    formatted,
                });
                state.seen_first_goroutine_frames = true;
                continue;
            }
            if let Some(sym) = extract_go_func_name(trimmed) {
                state.last_func_name = Some(sym);
            }
            continue;
        }
        if skipping_secondary_goroutines {
            if trimmed.starts_with("exit status ") {
                skipping_secondary_goroutines = false;
            }
            continue;
        }
        if let Some(fcap) = GO_PANIC_FRAME_RE.captures(line) {
            let raw_file = &fcap[1];
            let file = normalize_workspace_rel_path(raw_file, workspace_root);
            let line_no: Option<usize> = fcap[2].parse().ok();
            let is_stdlib = is_go_stdlib_frame(file.as_deref());
            let display_path = file.as_deref().unwrap_or(raw_file);
            let formatted = match line_no {
                Some(l) => format!("{display_path}:{l}"),
                None => display_path.to_string(),
            };
            active_panic = Some(ActiveGoPanic {
                message: "Go panic".to_string(),
                test_name: current_test.clone(),
                frames: vec![GoStackFrame {
                    is_stdlib,
                    file,
                    line: line_no,
                    formatted,
                }],
                seen_first_goroutine_frames: true,
                last_func_name: None,
            });
            continue;
        }
        if let Some(cap) = GO_LOC_RE.captures(line) {
            let raw_file = &cap[1];
            let file = normalize_workspace_rel_path(raw_file, workspace_root);
            let is_test_file = raw_file.ends_with("_test.go");
            let line_no: Option<usize> = cap[2].parse().ok();
            let col: Option<usize> = cap.get(3).and_then(|m| m.as_str().parse().ok());
            let message = cap[4].trim().to_string();
            let is_compile_error =
                col.is_some() || (!line.starts_with([' ', '\t']) && !is_test_file);

            if is_compile_error {
                current_test = None;
                active_tests.clear();
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "compile_error".to_string(),
                    code: None,
                    file,
                    line: line_no,
                    column: col,
                    end_line: line_no,
                    symbol_signature: None,
                    ast_context: None,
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
                    ast_context: None,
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
                    symbol_signature: None,
                    ast_context: None,
                    message,
                    clean_stack_trace: vec![],
                    hint: None,
                });
            }
        }
    }

    flush_go_panic(&mut active_panic, &mut diags);
    resolve_subpackage_go_files(&mut diags, workspace_root);
    for d in &mut diags {
        if let Some(ctx) = extract_snippet(workspace_root, d.file.as_deref(), d.line) {
            if d.symbol_signature.is_none() {
                d.symbol_signature = ctx.enclosing_symbol.clone();
            }
            d.ast_context = Some(ctx);
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_helper_boundaries_kill_mutants() {
        assert!(is_go_stdlib_frame(None));
        assert!(is_go_stdlib_frame(Some("runtime/panic.go")));
        assert!(is_go_stdlib_frame(Some("testing/testing.go")));
        assert!(!is_go_stdlib_frame(Some("pkg/foo.go")));

        assert_eq!(extract_go_func_name(""), None);
        assert_eq!(extract_go_func_name("goroutine 1 [running]:"), None);
        assert_eq!(extract_go_func_name("created by main.main()"), None);
        assert_eq!(extract_go_func_name("panic: boom()"), None);
        assert_eq!(extract_go_func_name("panic:foo()"), None);
        assert_eq!(extract_go_func_name("fatal error: oom()"), None);
        assert_eq!(extract_go_func_name("not a func()"), None);
        assert_eq!(
            extract_go_func_name("example.com/pkg/a.Foo(0x1)"),
            Some("a.Foo".into())
        );

        assert!(is_basename_go_file("foo_test.go"));
        assert!(!is_basename_go_file("pkg/foo_test.go"));
        assert!(!is_basename_go_file("foo.rs"));

        let dir = tempfile::tempdir().unwrap();
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(dir.path().join("d1/d2/d3")).unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::create_dir_all(dir.path().join("vendor")).unwrap();
        std::fs::create_dir_all(dir.path().join("a/sub")).unwrap();
        std::fs::write(dir.path().join("root.go"), "package main\n").unwrap();
        std::fs::write(dir.path().join("d1/d2/deep.go"), "package d2\n").unwrap();
        std::fs::write(dir.path().join("d1/d2/d3/too_deep.go"), "package d3\n").unwrap();
        std::fs::write(dir.path().join(".git/ignored.go"), "package x\n").unwrap();
        std::fs::write(dir.path().join("vendor/ignored.go"), "package x\n").unwrap();
        std::fs::write(dir.path().join("a/sub/dup.go"), "package sub\n").unwrap();
        std::fs::write(dir.path().join("a/notes.txt"), "txt\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("root.go"), dir.path().join("sym.go")).unwrap();

        assert!(is_existing_workspace_file(dir.path(), &canon, "root.go"));
        assert!(!is_existing_workspace_file(dir.path(), &canon, "d1"));
        assert!(!is_existing_workspace_file(
            dir.path(),
            &canon,
            "missing.go"
        ));

        assert_eq!(
            resolve_via_import_path_suffix("example.com/a/sub", "dup.go", dir.path(), &canon),
            Some("a/sub/dup.go".into())
        );
        assert_eq!(
            resolve_via_import_path_suffix("example.com/no/match", "dup.go", dir.path(), &canon),
            None
        );

        let depth2 = walk_go_files_bounded_with_limits(dir.path(), &canon, 2, 100);
        assert!(depth2.contains_key("deep.go"));
        assert!(!depth2.contains_key("too_deep.go"));
        assert!(!depth2.contains_key("ignored.go"));
        assert!(!depth2.contains_key("sym.go"));
        assert!(!depth2.contains_key("notes.txt"));

        let depth1 = walk_go_files_bounded_with_limits(dir.path(), &canon, 1, 100);
        assert!(!depth1.contains_key("deep.go"));

        let entry_cap_1 = walk_go_files_bounded_with_limits(dir.path(), &canon, 5, 1);
        let total_files_1: usize = entry_cap_1.values().map(Vec::len).sum();
        assert!(total_files_1 <= 1);
        let entry_cap_0 = walk_go_files_bounded_with_limits(dir.path(), &canon, 5, 0);
        assert!(entry_cap_0.is_empty());

        let single_dir = tempfile::tempdir().unwrap();
        let single_canon = std::fs::canonicalize(single_dir.path()).unwrap();
        std::fs::write(single_dir.path().join("only.go"), "package main\n").unwrap();
        let single_cap = walk_go_files_bounded_with_limits(single_dir.path(), &single_canon, 5, 1);
        assert!(single_cap.contains_key("only.go"));

        let mk_diag = |file: Option<&str>| DistilledDiagnostic {
            id: "diag_1".into(),
            severity: "error".into(),
            category: "test_failure".into(),
            code: None,
            file: file.map(String::from),
            line: Some(1),
            column: None,
            end_line: Some(1),
            symbol_signature: None,
            ast_context: None,
            message: "m".into(),
            clean_stack_trace: vec![],
            hint: None,
        };
        assert!(!needs_subpackage_walk(&[], dir.path(), &canon));
        assert!(!needs_subpackage_walk(&[mk_diag(None)], dir.path(), &canon));
        assert!(!needs_subpackage_walk(
            &[mk_diag(Some("root.go"))],
            dir.path(),
            &canon
        ));
        assert!(!needs_subpackage_walk(
            &[mk_diag(Some("a/sub/dup.go"))],
            dir.path(),
            &canon
        ));
        assert!(needs_subpackage_walk(
            &[mk_diag(Some("only_test.go"))],
            dir.path(),
            &canon
        ));

        // `?   \t` clears current_test so subsequent standalone test line is emitted unattributed.
        let no_tests_log = "\
=== RUN   TestBeforeNoTests
    shared_test.go:5: x
?   \texample.com/no\t[no test files]
    other_test.go:1: y
";
        let no_tests_diags = parse_go_text(no_tests_log, None);
        assert_eq!(no_tests_diags.len(), 1, "{no_tests_diags:?}");
        assert_eq!(no_tests_diags[0].file.as_deref(), Some("other_test.go"));
        assert_eq!(no_tests_diags[0].symbol_signature, None);

        // `ok  \t` and `?   \t` advance pkg_diag_start so a later package FAIL cannot rewrite prior diags.
        // Add a second `shared_test.go` so Tier-3 unique-basename walk stays ambiguous.
        let pkg_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(pkg_dir.path().join("pkg/a")).unwrap();
        std::fs::create_dir_all(pkg_dir.path().join("pkg/b")).unwrap();
        std::fs::write(pkg_dir.path().join("pkg/a/shared_test.go"), "package a\n").unwrap();
        std::fs::write(pkg_dir.path().join("pkg/b/shared_test.go"), "package b\n").unwrap();
        let after_ok_log = "\
    shared_test.go:5: first
ok  \texample.com/ok\t0.001s
FAIL\texample.com/demo/pkg/b\t0.001s
";
        let after_ok_diags = parse_go_text(after_ok_log, Some(pkg_dir.path()));
        assert_eq!(after_ok_diags.len(), 1, "{after_ok_diags:?}");
        assert_eq!(after_ok_diags[0].file.as_deref(), Some("shared_test.go"));

        let after_q_log = "\
    shared_test.go:5: first
?   \texample.com/no\t[no test files]
FAIL\texample.com/demo/pkg/b\t0.001s
";
        let after_q_diags = parse_go_text(after_q_log, Some(pkg_dir.path()));
        assert_eq!(after_q_diags.len(), 1, "{after_q_diags:?}");
        assert_eq!(after_q_diags[0].file.as_deref(), Some("shared_test.go"));
    }
}
