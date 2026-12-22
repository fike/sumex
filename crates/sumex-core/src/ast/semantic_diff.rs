// SPDX-License-Identifier: Apache-2.0

//! Polyglot Semantic AST Diff over public API signatures extracted by `tree-sitter`.

use super::{AstLanguage, extract_public_signatures_checked};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// A single public symbol whose signature changed without being added or removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifiedSignature {
    pub symbol_key: String,
    pub before: String,
    pub after: String,
}

/// Public API surface delta computed for a single source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSemanticDiff {
    pub path: String,
    pub language: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<ModifiedSignature>,
    pub internal_only: bool,
    pub parse_fallback: bool,
}

/// Aggregated public API diff across all changed source files in a patch or pull request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SemanticDiffSummary {
    pub files: Vec<FileSemanticDiff>,
    pub total_added: usize,
    pub total_removed: usize,
    pub total_modified: usize,
    pub internal_only_files: usize,
    pub truncated_files: usize,
}

fn strip_leading_attrs_and_decorators(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(after_hash) = s.strip_prefix("#[") {
            let mut depth = 1usize;
            let mut in_str = false;
            let mut escaped = false;
            let mut end_idx = None;
            for (idx, ch) in after_hash.char_indices() {
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        in_str = false;
                    }
                    continue;
                }
                match ch {
                    '"' => in_str = true,
                    '[' => depth = depth.saturating_add(1),
                    ']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end_idx = Some(idx + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(idx) = end_idx {
                s = after_hash.get(idx..).unwrap_or("");
                continue;
            }
            return s;
        }
        if let Some(after_at) = s.strip_prefix('@') {
            let mut end_idx = after_at.len();
            let mut paren_depth = 0usize;
            for (idx, ch) in after_at.char_indices() {
                match ch {
                    '(' => paren_depth = paren_depth.saturating_add(1),
                    ')' => paren_depth = paren_depth.saturating_sub(1),
                    c if c.is_whitespace() && paren_depth == 0 => {
                        end_idx = idx;
                        break;
                    }
                    _ => {}
                }
            }
            s = after_at.get(end_idx..).unwrap_or("");
            continue;
        }
        return s;
    }
}

fn normalize_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_container_key(container: &str) -> String {
    let stripped = strip_leading_attrs_and_decorators(container);
    normalize_ws(stripped)
}

fn clean_ident_token(raw: &str) -> &str {
    let end = raw
        .find(['<', '(', ':', '{', '=', ';', ','])
        .unwrap_or(raw.len());
    raw.get(..end).unwrap_or(raw).trim()
}

fn strip_rust_mod_prefix(mut sig: &str) -> (String, &str) {
    let mut prefix = String::new();
    while let Some(after_mod) = sig.strip_prefix("mod ") {
        let Some((mod_seg, rest)) = after_mod.split_once("::") else {
            break;
        };
        let mod_name = mod_seg.trim();
        if mod_name.is_empty() || mod_name.contains(' ') {
            break;
        }
        prefix.push_str("mod ");
        prefix.push_str(mod_name);
        prefix.push_str("::");
        sig = rest.trim_start();
    }
    (prefix, sig)
}

fn skip_leading_modifiers(raw: &str) -> &str {
    let mut s = strip_leading_attrs_and_decorators(raw);
    loop {
        s = s.trim_start();
        if let Some(after_pub) = s.strip_prefix("pub(")
            && let Some((_, rest)) = after_pub.split_once(')')
        {
            s = rest;
            continue;
        }
        let Some((tok, rest)) = s.split_once(char::is_whitespace) else {
            return s;
        };
        let is_modifier = matches!(
            tok,
            "pub"
                | "export"
                | "default"
                | "declare"
                | "async"
                | "unsafe"
                | "extern"
                | "abstract"
                | "static"
                | "final"
                | "public"
                | "protected"
                | "readonly"
                | "override"
        );
        if is_modifier {
            s = rest;
            continue;
        }
        if tok == "const" && rest.trim_start().starts_with("fn ") {
            s = rest;
            continue;
        }
        return s;
    }
}

fn extract_go_func_name(after_func: &str) -> Option<String> {
    let s = after_func.trim_start();
    if let Some(rest) = s.strip_prefix('(') {
        let (recv, after) = rest.split_once(')')?;
        let recv_type = recv.split_whitespace().last().unwrap_or("");
        let name = after
            .split_whitespace()
            .next()
            .map(clean_ident_token)
            .filter(|n| !n.is_empty())?;
        return Some(format!("func({recv_type}).{name}"));
    }
    let name = s
        .split_whitespace()
        .next()
        .map(clean_ident_token)
        .filter(|n| !n.is_empty())?;
    Some(format!("func:{name}"))
}

fn extract_item_key(raw: &str) -> Option<String> {
    let s = skip_leading_modifiers(raw).trim_start();
    if s.is_empty() {
        return None;
    }
    let mut parts = s.split_whitespace();
    let first = parts.next()?;
    if first == "func" {
        let rest = s.get(4..).unwrap_or("");
        return extract_go_func_name(rest);
    }
    if matches!(
        first,
        "fn" | "struct"
            | "enum"
            | "trait"
            | "union"
            | "type"
            | "const"
            | "static"
            | "mod"
            | "macro_rules!"
            | "function"
            | "class"
            | "interface"
            | "let"
            | "var"
            | "namespace"
            | "def"
            | "record"
    ) {
        let name = parts
            .next()
            .map(clean_ident_token)
            .filter(|n| !n.is_empty())?;
        return Some(format!("{first}:{name}"));
    }
    // Java methods/constructors without a declaration keyword (e.g. `String greet(int x)`).
    let before_paren = s.split_once('(')?.0.trim();
    let name = before_paren
        .split_whitespace()
        .last()
        .map(clean_ident_token)
        .filter(|n| !n.is_empty())?;
    Some(format!("method:{name}"))
}

fn signature_symbol_key(sig: &str) -> Option<String> {
    let (mod_prefix, rest) = strip_rust_mod_prefix(sig.trim());
    if let Some((container, member)) = rest.split_once(" :: ") {
        let key = format!(
            "{mod_prefix}{}::{}",
            normalize_container_key(container),
            extract_item_key(member)?
        );
        Some(key)
    } else {
        Some(format!("{mod_prefix}{}", extract_item_key(rest)?))
    }
}

fn multiset_diff(before: &[String], after: &[String]) -> (Vec<String>, Vec<String>) {
    let mut before_counts: HashMap<&str, usize> = HashMap::new();
    for sig in before {
        *before_counts.entry(sig.as_str()).or_insert(0) += 1;
    }
    let mut only_after = Vec::new();
    for sig in after {
        if let Some(cnt) = before_counts.get_mut(sig.as_str())
            && *cnt > 0
        {
            *cnt -= 1;
            continue;
        }
        only_after.push(sig.clone());
    }
    let mut only_before = Vec::new();
    for (sig, cnt) in before_counts {
        for _ in 0..cnt {
            only_before.push(sig.to_string());
        }
    }
    only_before.sort();
    only_after.sort();
    (only_before, only_after)
}

fn unique_key_indices(sigs: &[String]) -> (HashMap<String, usize>, HashSet<String>) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut first_idx: HashMap<String, usize> = HashMap::new();
    for (idx, sig) in sigs.iter().enumerate() {
        if let Some(key) = signature_symbol_key(sig) {
            *counts.entry(key.clone()).or_insert(0) += 1;
            first_idx.entry(key).or_insert(idx);
        }
    }
    let mut unique = HashMap::new();
    let mut ambiguous = HashSet::new();
    for (key, cnt) in counts {
        if cnt == 1 {
            if let Some(idx) = first_idx.get(&key).copied() {
                unique.insert(key, idx);
            }
        } else {
            ambiguous.insert(key);
        }
    }
    (unique, ambiguous)
}

/// Computes the public API semantic diff between `base_source` and `head_source` for `path`.
/// Returns `None` if the file extension is not supported by `AstLanguage`.
pub fn diff_file_public_api(
    path: &str,
    base_source: Option<&str>,
    head_source: Option<&str>,
) -> Option<FileSemanticDiff> {
    let lang = AstLanguage::from_path(Path::new(path))?;
    let language = lang.canonical_name().to_string();

    let before_opt = match base_source {
        None => Some(Vec::new()),
        Some(src) => extract_public_signatures_checked(lang, src),
    };
    let after_opt = match head_source {
        None => Some(Vec::new()),
        Some(src) => extract_public_signatures_checked(lang, src),
    };

    let (Some(before), Some(after)) = (before_opt, after_opt) else {
        return Some(FileSemanticDiff {
            path: path.to_string(),
            language,
            added: Vec::new(),
            removed: Vec::new(),
            modified: Vec::new(),
            internal_only: false,
            parse_fallback: true,
        });
    };

    let (only_before, only_after) = multiset_diff(&before, &after);
    let (before_unique, _before_ambig) = unique_key_indices(&only_before);
    let (after_unique, _after_ambig) = unique_key_indices(&only_after);

    let mut matched_before = vec![false; only_before.len()];
    let mut matched_after = vec![false; only_after.len()];
    let mut modified = Vec::new();

    for (key, b_idx) in &before_unique {
        if let Some(&a_idx) = after_unique.get(key)
            && let (Some(b_sig), Some(a_sig)) = (only_before.get(*b_idx), only_after.get(a_idx))
            && let (Some(mb), Some(ma)) =
                (matched_before.get_mut(*b_idx), matched_after.get_mut(a_idx))
        {
            *mb = true;
            *ma = true;
            modified.push(ModifiedSignature {
                symbol_key: key.clone(),
                before: b_sig.clone(),
                after: a_sig.clone(),
            });
        }
    }

    let mut removed: Vec<String> = only_before
        .into_iter()
        .zip(matched_before)
        .filter_map(|(sig, used)| (!used).then_some(sig))
        .collect();
    let mut added: Vec<String> = only_after
        .into_iter()
        .zip(matched_after)
        .filter_map(|(sig, used)| (!used).then_some(sig))
        .collect();

    added.sort();
    removed.sort();
    modified.sort_by(|a, b| a.symbol_key.cmp(&b.symbol_key));
    let internal_only = added.is_empty() && removed.is_empty() && modified.is_empty();

    Some(FileSemanticDiff {
        path: path.to_string(),
        language,
        added,
        removed,
        modified,
        internal_only,
        parse_fallback: false,
    })
}

/// Aggregates, prioritizes (breaking -> modified -> added -> fallback -> internal-only),
/// and truncates file semantic diffs to `max_files`.
pub fn summarize_semantic_diffs(
    mut entries: Vec<FileSemanticDiff>,
    max_files: usize,
) -> SemanticDiffSummary {
    let mut total_added = 0usize;
    let mut total_removed = 0usize;
    let mut total_modified = 0usize;
    let mut internal_only_files = 0usize;
    for entry in &entries {
        total_added = total_added.saturating_add(entry.added.len());
        total_removed = total_removed.saturating_add(entry.removed.len());
        total_modified = total_modified.saturating_add(entry.modified.len());
        if entry.internal_only {
            internal_only_files = internal_only_files.saturating_add(1);
        }
    }

    entries.sort_by(|a, b| {
        let rank = |e: &FileSemanticDiff| -> u8 {
            if !e.removed.is_empty() {
                0
            } else if !e.modified.is_empty() {
                1
            } else if !e.added.is_empty() {
                2
            } else if e.parse_fallback {
                3
            } else {
                4
            }
        };
        rank(a).cmp(&rank(b)).then_with(|| a.path.cmp(&b.path))
    });

    let original_len = entries.len();
    entries.truncate(max_files);
    let truncated_files = original_len.saturating_sub(entries.len());

    SemanticDiffSummary {
        files: entries,
        total_added,
        total_removed,
        total_modified,
        internal_only_files,
        truncated_files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_internal_only_and_public_api_changes() {
        let base = r#"
            pub struct Config { pub timeout: u64 }
            pub fn compute(x: u32) -> u32 { x + 1 }
            pub fn legacy() {}
            impl Config {
                pub fn run(&self) -> u64 { self.timeout }
            }
        "#;
        let internal = r#"
            // changed comment
            pub struct Config { pub timeout: u64 }
            pub fn compute(x: u32) -> u32 { let y = x.saturating_add(1); y }
            pub fn legacy() {}
            impl Config {
                pub fn run(&self) -> u64 { self.timeout.max(1) }
            }
        "#;
        let same = diff_file_public_api("src/lib.rs", Some(base), Some(internal)).unwrap();
        assert!(same.internal_only);
        assert!(!same.parse_fallback);
        assert!(same.added.is_empty());
        assert!(same.removed.is_empty());
        assert!(same.modified.is_empty());

        let head = r#"
            pub struct Config { pub timeout: u64 }
            pub fn compute(x: u64) -> u64 { x }
            pub fn fresh() -> bool { true }
            impl Config {
                pub fn run(&self, force: bool) -> u64 { if force { 0 } else { self.timeout } }
            }
        "#;
        let diff = diff_file_public_api("src/lib.rs", Some(base), Some(head)).unwrap();
        assert!(!diff.internal_only);
        assert_eq!(diff.language, "rust");
        assert_eq!(diff.added.len(), 1);
        assert!(diff.added[0].contains("fresh"));
        assert_eq!(diff.removed.len(), 1);
        assert!(diff.removed[0].contains("legacy"));
        assert_eq!(diff.modified.len(), 2);
        assert!(diff.modified.iter().any(|m| m.symbol_key == "fn:compute"));
        assert!(
            diff.modified
                .iter()
                .any(|m| m.symbol_key.contains("impl Config::fn:run"))
        );
    }

    #[test]
    fn polyglot_ts_python_go_java_and_edge_cases() {
        let ts = diff_file_public_api(
            "src/api.ts",
            Some("export function greet(name: string): string { return name; }\n"),
            Some("export function greet(name: string, loud?: boolean): string { return name; }\nexport interface Opts { a: number }\n"),
        )
        .unwrap();
        assert_eq!(ts.language, "typescript");
        assert_eq!(ts.modified.len(), 1);
        assert_eq!(ts.added.len(), 1);
        assert!(ts.removed.is_empty());

        let py = diff_file_public_api(
            "app/svc.py",
            Some("def run(a: int) -> int:\n    return a\n"),
            Some("def run(a: int, b: int) -> int:\n    return a + b\nclass Svc:\n    pass\n"),
        )
        .unwrap();
        assert_eq!(py.language, "python");
        assert_eq!(py.modified.len(), 1);
        assert_eq!(py.added.len(), 1);

        let go = diff_file_public_api(
            "pkg/srv.go",
            Some("package srv\ntype S struct{}\nfunc (s *S) Handle(x int) int { return x }\nfunc Open() {}\n"),
            Some("package srv\ntype S struct{}\nfunc (s *S) Handle(x string) error { return nil }\nfunc Open() {}\n"),
        )
        .unwrap();
        assert_eq!(go.language, "go");
        assert_eq!(go.modified.len(), 1);
        assert_eq!(go.modified[0].symbol_key, "func(*S).Handle");

        let java = diff_file_public_api(
            "src/Greeter.java",
            Some("public class Greeter { public String greet(int x) { return \"\"; } }\n"),
            Some("public class Greeter { public String greet(String x) { return x; } }\n"),
        )
        .unwrap();
        assert_eq!(java.language, "java");
        assert_eq!(java.modified.len(), 1);
        assert!(java.modified[0].symbol_key.ends_with("method:greet"));

        // Unsupported extension -> None.
        assert!(diff_file_public_api("README.md", Some("a"), Some("b")).is_none());

        // New & deleted files.
        let added_file = diff_file_public_api("src/new.rs", None, Some("pub fn ok() {}")).unwrap();
        assert_eq!(added_file.added.len(), 1);
        assert!(added_file.removed.is_empty());
        assert!(!added_file.internal_only);

        let deleted_file =
            diff_file_public_api("src/old.rs", Some("pub fn bye() {}"), None).unwrap();
        assert_eq!(deleted_file.removed.len(), 1);
        assert!(deleted_file.added.is_empty());
        assert!(!deleted_file.internal_only);

        let mod_only = diff_file_public_api(
            "src/mod.rs",
            Some("pub fn m(a: u8) {}"),
            Some("pub fn m(a: u16) {}"),
        )
        .unwrap();
        assert_eq!(mod_only.modified.len(), 1);
        assert!(!mod_only.internal_only);

        // Syntax error -> parse_fallback.
        let broken =
            diff_file_public_api("src/bad.rs", Some("pub fn ({"), Some("pub fn ok() {}")).unwrap();
        assert!(broken.parse_fallback);
        assert!(!broken.internal_only);
    }

    #[test]
    fn ambiguous_duplicate_keys_and_summary_priority_truncation() {
        // Duplicate Java overloads share the same symbol_key, so they stay added/removed rather than guessing a pair.
        let ambig = diff_file_public_api(
            "src/Over.java",
            Some("public class Over { public void f(int a) {} public void f(long b) {} }\n"),
            Some("public class Over { public void f(String a) {} public void f(boolean b) {} }\n"),
        )
        .unwrap();
        assert!(ambig.modified.is_empty());
        assert_eq!(ambig.added.len(), 2);
        assert_eq!(ambig.removed.len(), 2);

        let entries = vec![
            FileSemanticDiff {
                path: "z_internal.rs".into(),
                language: "rust".into(),
                added: vec![],
                removed: vec![],
                modified: vec![],
                internal_only: true,
                parse_fallback: false,
            },
            FileSemanticDiff {
                path: "m_fallback.rs".into(),
                language: "rust".into(),
                added: vec![],
                removed: vec![],
                modified: vec![],
                internal_only: false,
                parse_fallback: true,
            },
            FileSemanticDiff {
                path: "d_added.rs".into(),
                language: "rust".into(),
                added: vec!["pub fn a()".into()],
                removed: vec![],
                modified: vec![],
                internal_only: false,
                parse_fallback: false,
            },
            FileSemanticDiff {
                path: "b_mod.rs".into(),
                language: "rust".into(),
                added: vec![],
                removed: vec![],
                modified: vec![ModifiedSignature {
                    symbol_key: "fn:m".into(),
                    before: "pub fn m()".into(),
                    after: "pub fn m(x: i32)".into(),
                }],
                internal_only: false,
                parse_fallback: false,
            },
            FileSemanticDiff {
                path: "a_rem.rs".into(),
                language: "rust".into(),
                added: vec![],
                removed: vec!["pub fn r()".into()],
                modified: vec![],
                internal_only: false,
                parse_fallback: false,
            },
        ];

        let summary = summarize_semantic_diffs(entries, 3);
        assert_eq!(summary.total_added, 1);
        assert_eq!(summary.total_removed, 1);
        assert_eq!(summary.total_modified, 1);
        assert_eq!(summary.internal_only_files, 1);
        assert_eq!(summary.truncated_files, 2);
        assert_eq!(
            summary
                .files
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            vec!["a_rem.rs", "b_mod.rs", "d_added.rs"]
        );

        // Helpers edge cases (nested rust mod prefix, attributes, decorators).
        assert_eq!(
            signature_symbol_key("mod inner::#[cfg(test)] pub const fn foo() -> u8"),
            Some("mod inner::fn:foo".into())
        );
        assert_eq!(
            signature_symbol_key("@deco(a = 1) def bar(x):"),
            Some("def:bar".into())
        );
        assert_eq!(
            signature_symbol_key("pub(crate) async fn baz<T>(x: T)"),
            Some("fn:baz".into())
        );
        assert_eq!(
            signature_symbol_key(
                "#[doc = \"a\\\"b]c\"] #[cfg(all(unix, target_os = \"linux\"))] pub const LIMIT: usize = 5;"
            ),
            Some("const:LIMIT".into())
        );
        assert_eq!(
            signature_symbol_key("mod a b::fn foo()"),
            Some("mod:a".into())
        );
        assert_eq!(signature_symbol_key("mod ::fn foo()"), None);
        assert_eq!(signature_symbol_key("func ()"), None);
        assert_eq!(
            signature_symbol_key("#[foo[bar]] pub fn nested()"),
            Some("fn:nested".into())
        );
        assert_eq!(signature_symbol_key("func <T>"), None);
        assert!(signature_symbol_key("   ").is_none());

        let (ob, oa) = multiset_diff(
            &["pub fn d()".into()],
            &["pub fn d()".into(), "pub fn d()".into()],
        );
        assert!(ob.is_empty());
        assert_eq!(oa, vec!["pub fn d()".to_string()]);
    }
}
