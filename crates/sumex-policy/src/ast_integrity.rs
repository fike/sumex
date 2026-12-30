// SPDX-License-Identifier: Apache-2.0

use super::diff::DiffHunk;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use sumex_core::{
    AstLanguage, TestIntegrityCounts, are_distinct_const_literals, count_test_integrity_strict,
    extract_test_fn_names, is_trivial_bool_expr,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct IntegrityDeltaSummary {
    pub(super) assertions_removed: bool,
    pub(super) suppressions_added: bool,
    pub(super) inline_test_added: bool,
}

fn comment_suppress_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"(?:eslint-disable|@ts-ignore|@ts-nocheck|@ts-expect-error|#\s*(?:ruff:\s*)?noqa|#\s*type:\s*ignore|#\s*pylint:\s*disable|//\s*nolint)",
        )
    });
    &RE
}

fn fallback_assert_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"(?:\b(?:debug_|prop_)?assert\w*\s*!|\bassert(?:[A-Z]\w*\s*\(|\.\w+\s*\(|\s+[^;\n]+|\s*\()|\bexpect\(|\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\(|#\s*\[\s*(?:(?:tokio|async_std)::)?test\b|#\s*\[\s*rstest\b|#\s*\[\s*cfg_attr\s*\([^\]\n]*\btest\b|@(?:Test|ParameterizedTest|RepeatedTest)\b)",
        )
    });
    &RE
}

fn fallback_rust_assert_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"(?:\b(?:debug_|prop_)?assert\w*\s*!|#\s*\[\s*(?:(?:tokio|async_std)::)?test\b|#\s*\[\s*rstest\b|#\s*\[\s*cfg_attr\s*\([^\]\n]*\btest\b)",
        )
    });
    &RE
}

fn fallback_eq_trivial(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> String { s.chars().filter(|c| !c.is_ascii_whitespace()).collect() };
    let na = norm(a);
    !na.is_empty() && na == norm(b)
}

fn count_fallback_trivial_assertions(code: &str) -> usize {
    static RUST_BOOL_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"\b(?:debug_|prop_)?assert\s*!\s*\(([^,\n)]+)")
    });
    static RUST_EQ_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"\b(?:debug_|prop_)?assert_eq\s*!\s*\(([^,\n]+),\s*([^,\n)]+)"
        )
    });
    static RUST_NE_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"\b(?:debug_|prop_)?assert_ne\s*!\s*\(([^,\n]+),\s*([^,\n)]+)"
        )
    });
    static EXPECT_EQ_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"\bexpect\s*\(([^)\n]+)\)\s*\.to(?:Be|Equal|StrictEqual)\s*\(([^)\n]+)\)"
        )
    });
    static EXPECT_NE_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"\bexpect\s*\(([^)\n]+)\)\s*\.not\.to(?:Be|Equal|StrictEqual)\s*\(([^)\n]+)\)"
        )
    });
    static PY_ASSERT_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"(?m)^\s*assert\s+([^;\n]+)$"));
    static JAVA_EQ_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"\bassertEquals\s*\(([^,\n]+),\s*([^,\n)]+)")
    });

    let mut count = 0usize;
    for caps in RUST_BOOL_RE.captures_iter(code) {
        if let Some(m) = caps.get(1)
            && is_trivial_bool_expr(m.as_str())
        {
            count += 1;
        }
    }
    for caps in RUST_EQ_RE.captures_iter(code) {
        if let (Some(a), Some(b)) = (caps.get(1), caps.get(2))
            && fallback_eq_trivial(a.as_str(), b.as_str())
        {
            count += 1;
        }
    }
    for caps in RUST_NE_RE.captures_iter(code) {
        if let (Some(a), Some(b)) = (caps.get(1), caps.get(2))
            && are_distinct_const_literals(a.as_str(), b.as_str())
        {
            count += 1;
        }
    }
    for caps in EXPECT_EQ_RE.captures_iter(code) {
        if let (Some(a), Some(b)) = (caps.get(1), caps.get(2))
            && fallback_eq_trivial(a.as_str(), b.as_str())
        {
            count += 1;
        }
    }
    for caps in EXPECT_NE_RE.captures_iter(code) {
        if let (Some(a), Some(b)) = (caps.get(1), caps.get(2))
            && are_distinct_const_literals(a.as_str(), b.as_str())
        {
            count += 1;
        }
    }
    for caps in PY_ASSERT_RE.captures_iter(code) {
        if let Some(m) = caps.get(1)
            && is_trivial_bool_expr(m.as_str())
        {
            count += 1;
        }
    }
    for caps in JAVA_EQ_RE.captures_iter(code) {
        if let (Some(a), Some(b)) = (caps.get(1), caps.get(2))
            && fallback_eq_trivial(a.as_str(), b.as_str())
        {
            count += 1;
        }
    }
    count
}

fn fallback_attr_suppress_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"(?:#\s*!?\s*\[\s*(?:allow|expect)\s*\(|#\s*!?\s*\[\s*cfg_attr\s*\([^\]\n]*\b(?:allow|expect|ignore)\b|#\s*\[\s*ignore\b|#\s*!?\s*\[\s*cfg\s*\(\s*(?:false|any\s*\(\s*\))\s*\)|\b(?:it|test|describe)\s*\.\s*only\s*\(|@pytest\.mark\.xfail\b|\b(?:Assume|Assumptions)\.assume\w*\s*\()",
        )
    });
    &RE
}

fn fallback_inline_test_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"(?m)^\s*(#\[test\]|#\[tokio::test\]|func Test|def test_|it\(|test\(|@Test\b)",
        )
    });
    &RE
}

pub(super) fn ast_language_for_policy_path(path: &str) -> Option<AstLanguage> {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = file_name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "rs" => Some(AstLanguage::Rust),
        "ts" | "js" | "mjs" | "cjs" => Some(AstLanguage::TypeScript),
        "tsx" | "jsx" => Some(AstLanguage::Tsx),
        "py" | "pyi" => Some(AstLanguage::Python),
        "go" => Some(AstLanguage::Go),
        "java" => Some(AstLanguage::Java),
        _ => None,
    }
}

pub(super) fn dedent_python(text: &str) -> String {
    let min_indent = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            line.bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count()
        })
        .min()
        .unwrap_or(0);
    if min_indent == 0 {
        return text.to_string();
    }
    text.lines()
        .map(|line| {
            if line.trim().is_empty() {
                ""
            } else {
                line.get(min_indent..).unwrap_or(line)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn count_ast_for_snippet(lang: AstLanguage, text: &str) -> Option<TestIntegrityCounts> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(TestIntegrityCounts::default());
    }
    if lang == AstLanguage::Rust {
        let wrapped = format!("{text}\nfn __sumex_attr_target() {{}}\n");
        if let Some(counts) = count_test_integrity_strict(lang, &wrapped) {
            return Some(counts);
        }
    }
    if let Some(counts) = count_test_integrity_strict(lang, text) {
        return Some(counts);
    }
    match lang {
        AstLanguage::Rust => {
            let wrapped = format!("fn __sumex_hunk() {{\n{text}\n}}\n");
            count_test_integrity_strict(lang, &wrapped)
        }
        AstLanguage::Go => {
            let wrapped = format!("package __sumex\nfunc __sumex_hunk() {{\n{text}\n}}\n");
            count_test_integrity_strict(lang, &wrapped)
        }
        AstLanguage::Java => {
            let as_class = format!("class __SumexHunk {{\n{text}\n}}\n");
            if let Some(counts) = count_test_integrity_strict(lang, &as_class) {
                return Some(counts);
            }
            let as_attr = format!("class __SumexHunk {{\n{text}\nvoid __m() {{}}\n}}\n");
            if let Some(counts) = count_test_integrity_strict(lang, &as_attr) {
                return Some(counts);
            }
            let as_method = format!("class __SumexHunk {{ void __m() {{\n{text}\n}} }}\n");
            count_test_integrity_strict(lang, &as_method)
        }
        AstLanguage::Python => {
            let dedented = dedent_python(text);
            if let Some(counts) = count_test_integrity_strict(lang, &dedented) {
                return Some(counts);
            }
            if dedented.trim_start().starts_with('@') {
                let wrapped = format!("{dedented}\ndef __sumex_target():\n    pass\n");
                count_test_integrity_strict(lang, &wrapped)
            } else {
                None
            }
        }
        AstLanguage::TypeScript | AstLanguage::Tsx => {
            let wrapped = format!("function __sumex_hunk() {{\n{text}\n}}\n");
            count_test_integrity_strict(lang, &wrapped)
        }
    }
}

struct AstHunkCounts {
    old_c: TestIntegrityCounts,
    new_c: TestIntegrityCounts,
    rem_comment_sup: usize,
    add_comment_sup: usize,
}

fn add_counts(acc: &mut TestIntegrityCounts, delta: TestIntegrityCounts) {
    acc.test_fns = acc.test_fns.saturating_add(delta.test_fns);
    acc.assertions = acc.assertions.saturating_add(delta.assertions);
    acc.trivial_assertions = acc
        .trivial_assertions
        .saturating_add(delta.trivial_assertions);
    acc.suppressions = acc.suppressions.saturating_add(delta.suppressions);
}

fn eval_ast_delta(
    old_c: TestIntegrityCounts,
    new_c: TestIntegrityCounts,
    rem_comment_sup: usize,
    add_comment_sup: usize,
) -> IntegrityDeltaSummary {
    IntegrityDeltaSummary {
        assertions_removed: new_c.test_fns < old_c.test_fns
            || new_c.assertions < old_c.assertions
            || new_c.non_trivial_assertions() < old_c.non_trivial_assertions(),
        suppressions_added: new_c.suppressions > old_c.suppressions
            || add_comment_sup > rem_comment_sup,
        inline_test_added: new_c.test_fns > old_c.test_fns,
    }
}

fn eval_regex_fallback_hunk(h: &DiffHunk) -> IntegrityDeltaSummary {
    let old_re = if h.old_is_rust {
        fallback_rust_assert_re()
    } else {
        fallback_assert_re()
    };
    let new_re = if h.new_is_rust {
        fallback_rust_assert_re()
    } else {
        fallback_assert_re()
    };
    let rem = old_re.find_iter(&h.removed_code).count();
    let add = new_re.find_iter(&h.added_code).count();
    let rem_non_trivial = rem.saturating_sub(count_fallback_trivial_assertions(&h.removed_code));
    let add_non_trivial = add.saturating_sub(count_fallback_trivial_assertions(&h.added_code));

    let attr_re = fallback_attr_suppress_re();
    let cmt_re = comment_suppress_re();
    let sup_add =
        attr_re.find_iter(&h.added_code).count() + cmt_re.find_iter(&h.added_comments).count();
    let sup_rem =
        attr_re.find_iter(&h.removed_code).count() + cmt_re.find_iter(&h.removed_comments).count();

    let inline_re = fallback_inline_test_re();
    let inline_add = inline_re.find_iter(&h.added_code).count();
    let inline_rem = inline_re.find_iter(&h.removed_code).count();

    IntegrityDeltaSummary {
        assertions_removed: rem > add || rem_non_trivial > add_non_trivial,
        suppressions_added: sup_add > sup_rem,
        inline_test_added: inline_add > inline_rem,
    }
}

fn merge_summary(acc: &mut IntegrityDeltaSummary, next: IntegrityDeltaSummary) {
    acc.assertions_removed |= next.assertions_removed;
    acc.suppressions_added |= next.suppressions_added;
    acc.inline_test_added |= next.inline_test_added;
}

enum EvaluatedHunk {
    Ast(AstHunkCounts),
    Fallback(IntegrityDeltaSummary),
}

fn derive_hunk_scope_key(
    h: &DiffHunk,
    old_lang: AstLanguage,
    new_lang: AstLanguage,
) -> Option<String> {
    let mut names = BTreeSet::new();
    for name in extract_test_fn_names(old_lang, &h.old_raw) {
        names.insert(name);
    }
    for name in extract_test_fn_names(new_lang, &h.new_raw) {
        names.insert(name);
    }
    if names.is_empty() {
        h.hunk_context.clone()
    } else {
        Some(names.into_iter().collect::<Vec<_>>().join(","))
    }
}

type ScopeKey<'a> = (&'a str, Option<String>);
type ScopeHunkGroup = (bool, Vec<EvaluatedHunk>);

pub(super) fn evaluate_code_hunks_integrity(code_hunks: &[&DiffHunk]) -> IntegrityDeltaSummary {
    let mut summary = IntegrityDeltaSummary::default();
    let mut per_scope: BTreeMap<ScopeKey<'_>, ScopeHunkGroup> = BTreeMap::new();
    let cmt_re = comment_suppress_re();

    for &h in code_hunks {
        let old_lang = h
            .old_path
            .as_deref()
            .or(h.new_path.as_deref())
            .and_then(ast_language_for_policy_path);
        let new_lang = h
            .new_path
            .as_deref()
            .or(h.old_path.as_deref())
            .and_then(ast_language_for_policy_path);

        let mut scope_key = None;
        let evaluated = if let (Some(ol), Some(nl)) = (old_lang, new_lang)
            && let Some(old_c) = count_ast_for_snippet(ol, &h.old_raw)
            && let Some(new_c) = count_ast_for_snippet(nl, &h.new_raw)
        {
            scope_key = derive_hunk_scope_key(h, ol, nl);
            EvaluatedHunk::Ast(AstHunkCounts {
                old_c,
                new_c,
                rem_comment_sup: cmt_re.find_iter(&h.removed_comments).count(),
                add_comment_sup: cmt_re.find_iter(&h.added_comments).count(),
            })
        } else {
            EvaluatedHunk::Fallback(eval_regex_fallback_hunk(h))
        };

        if h.framed_hunk
            && let Some(file_key) = h.new_path.as_deref().or(h.old_path.as_deref())
        {
            let entry = per_scope
                .entry((file_key, scope_key))
                .or_insert_with(|| (true, Vec::new()));
            if matches!(evaluated, EvaluatedHunk::Fallback(_)) {
                entry.0 = false;
            }
            entry.1.push(evaluated);
        } else {
            let hunk_summary = match evaluated {
                EvaluatedHunk::Ast(a) => {
                    eval_ast_delta(a.old_c, a.new_c, a.rem_comment_sup, a.add_comment_sup)
                }
                EvaluatedHunk::Fallback(f) => f,
            };
            merge_summary(&mut summary, hunk_summary);
        }
    }

    for (_, (all_ast, hunks)) in per_scope {
        if all_ast {
            let mut old_total = TestIntegrityCounts::default();
            let mut new_total = TestIntegrityCounts::default();
            let mut rem_cmt = 0usize;
            let mut add_cmt = 0usize;
            for item in hunks {
                if let EvaluatedHunk::Ast(a) = item {
                    add_counts(&mut old_total, a.old_c);
                    add_counts(&mut new_total, a.new_c);
                    rem_cmt = rem_cmt.saturating_add(a.rem_comment_sup);
                    add_cmt = add_cmt.saturating_add(a.add_comment_sup);
                }
            }
            merge_summary(
                &mut summary,
                eval_ast_delta(old_total, new_total, rem_cmt, add_cmt),
            );
        } else {
            for item in hunks {
                let hunk_summary = match item {
                    EvaluatedHunk::Ast(a) => {
                        eval_ast_delta(a.old_c, a.new_c, a.rem_comment_sup, a.add_comment_sup)
                    }
                    EvaluatedHunk::Fallback(f) => f,
                };
                merge_summary(&mut summary, hunk_summary);
            }
        }
    }

    summary
}
