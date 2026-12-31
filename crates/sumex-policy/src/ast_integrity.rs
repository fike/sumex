// SPDX-License-Identifier: Apache-2.0

use super::diff::DiffHunk;
use regex::Regex;
use std::sync::LazyLock;
use sumex_core::{
    AstLanguage, ScopedTestIntegrityCounts, TestIntegrityCounts, are_distinct_const_literals,
    count_test_integrity_scoped_strict, is_trivial_bool_expr,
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
            r"(?:#\s*!?\s*\[\s*(?:allow|expect)\s*\(|#\s*!?\s*\[\s*cfg_attr\s*\([^\]\n]*\b(?:allow|expect|ignore)\b|#\s*\[\s*ignore\b|#\s*!?\s*\[\s*cfg\s*\(\s*(?:false|any\s*\(\s*\)|not\s*\(\s*test\s*\))\s*\)|\b(?:it|test|describe)\s*\.\s*only\s*\(|\b(?:xdescribe|fdescribe|fit|xit|xtest)\s*\(|@pytest\.mark\.xfail\b|\b(?:Assume|Assumptions)\.assume\w*\s*\()",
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

pub(super) fn count_ast_for_snippet(
    lang: AstLanguage,
    text: &str,
) -> Option<ScopedTestIntegrityCounts> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(ScopedTestIntegrityCounts::default());
    }
    if lang == AstLanguage::Rust {
        let wrapped = format!("{text}\nfn __sumex_attr_target() {{}}\n");
        if let Some(counts) = count_test_integrity_scoped_strict(lang, &wrapped) {
            return Some(counts);
        }
    }
    if let Some(counts) = count_test_integrity_scoped_strict(lang, text) {
        return Some(counts);
    }
    match lang {
        AstLanguage::Rust => {
            let wrapped = format!("fn __sumex_hunk() {{\n{text}\n}}\n");
            count_test_integrity_scoped_strict(lang, &wrapped)
        }
        AstLanguage::Go => {
            let wrapped = format!("package __sumex\nfunc __sumex_hunk() {{\n{text}\n}}\n");
            count_test_integrity_scoped_strict(lang, &wrapped)
        }
        AstLanguage::Java => {
            let as_class = format!("class __SumexHunk {{\n{text}\n}}\n");
            if let Some(counts) = count_test_integrity_scoped_strict(lang, &as_class) {
                return Some(counts);
            }
            let as_attr = format!("class __SumexHunk {{\n{text}\nvoid __m() {{}}\n}}\n");
            if let Some(counts) = count_test_integrity_scoped_strict(lang, &as_attr) {
                return Some(counts);
            }
            let as_method = format!("class __SumexHunk {{ void __m() {{\n{text}\n}} }}\n");
            count_test_integrity_scoped_strict(lang, &as_method)
        }
        AstLanguage::Python => {
            let dedented = dedent_python(text);
            if let Some(counts) = count_test_integrity_scoped_strict(lang, &dedented) {
                return Some(counts);
            }
            if dedented.trim_start().starts_with('@') {
                let wrapped = format!("{dedented}\ndef __sumex_target():\n    pass\n");
                count_test_integrity_scoped_strict(lang, &wrapped)
            } else {
                None
            }
        }
        AstLanguage::TypeScript | AstLanguage::Tsx => {
            let wrapped = format!("function __sumex_hunk() {{\n{text}\n}}\n");
            count_test_integrity_scoped_strict(lang, &wrapped)
        }
    }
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

fn eval_scoped_ast_delta(
    old_s: &ScopedTestIntegrityCounts,
    new_s: &ScopedTestIntegrityCounts,
    rem_comment_sup: usize,
    add_comment_sup: usize,
) -> IntegrityDeltaSummary {
    let mut summary = eval_ast_delta(old_s.total, new_s.total, rem_comment_sup, add_comment_sup);
    let unscoped_delta = eval_ast_delta(old_s.unscoped, new_s.unscoped, 0, 0);
    summary.assertions_removed |= unscoped_delta.assertions_removed;
    summary.suppressions_added |= unscoped_delta.suppressions_added;
    for (name, &old_c) in &old_s.per_fn {
        let new_c = new_s.per_fn.get(name).copied().unwrap_or_default();
        let fn_delta = eval_ast_delta(old_c, new_c, 0, 0);
        summary.assertions_removed |= fn_delta.assertions_removed;
        summary.suppressions_added |= fn_delta.suppressions_added;
    }
    for (name, &new_c) in &new_s.per_fn {
        if !old_s.per_fn.contains_key(name) && new_c.suppressions > 0 {
            summary.suppressions_added = true;
        }
    }
    summary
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

pub(super) fn evaluate_code_hunks_integrity(code_hunks: &[&DiffHunk]) -> IntegrityDeltaSummary {
    let mut summary = IntegrityDeltaSummary::default();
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

        let hunk_summary = if let (Some(ol), Some(nl)) = (old_lang, new_lang)
            && let Some(old_s) = count_ast_for_snippet(ol, &h.old_raw)
            && let Some(new_s) = count_ast_for_snippet(nl, &h.new_raw)
        {
            eval_scoped_ast_delta(
                &old_s,
                &new_s,
                cmt_re.find_iter(&h.removed_comments).count(),
                cmt_re.find_iter(&h.added_comments).count(),
            )
        } else {
            eval_regex_fallback_hunk(h)
        };
        merge_summary(&mut summary, hunk_summary);
    }

    summary
}
