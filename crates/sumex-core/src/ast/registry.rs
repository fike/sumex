// SPDX-License-Identifier: Apache-2.0

use super::normalize::{node_code, signature_without_body};
use super::queries;
use super::{AstLanguage, ExtractedApi, parse_ast};
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use thiserror::Error;
use tree_sitter::{Language, Node, Parser, Query, QueryCursor, StreamingIterator};

/// Maximum size of a single external `.scm` query file loaded from disk.
pub const MAX_SCM_FILE_BYTES: u64 = 256 * 1024;
/// Maximum number of matches executed per Tree-sitter query cursor before failing closed.
const QUERY_MATCH_LIMIT: u32 = 8_192;

#[derive(Debug, Error)]
pub enum AstRegistryError {
    #[error("invalid language id '{0}' (expected lowercase [a-z][a-z0-9_-]{{0,63}})")]
    InvalidLanguageId(String),
    #[error("failed compiling {query_name}.scm for '{language_id}': {message}")]
    InvalidQuery {
        language_id: String,
        query_name: &'static str,
        message: String,
    },
    #[error("invalid WASM grammar binary: {0}")]
    InvalidWasm(String),
    #[error("WASM grammar digest mismatch for '{language_id}': expected {expected}, got {actual}")]
    DigestMismatch {
        language_id: String,
        expected: String,
        actual: String,
    },
    #[error("path containment violation: {0}")]
    PathViolation(String),
    #[error("size limit exceeded: {0}")]
    SizeLimitExceeded(String),
    #[error("WASM grammar '{language_id}' ({sha256}) not found in cache")]
    NotFound { language_id: String, sha256: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("CAS error: {0}")]
    Cas(String),
    #[error(
        "WASM grammar loading for '{language_id}' requires building sumex-core with feature `wasm-grammars`"
    )]
    WasmFeatureDisabled { language_id: String },
    #[error("failed loading WASM grammar '{language_id}': {message}")]
    WasmLoadFailed {
        language_id: String,
        message: String,
    },
}

/// Declarative source files comprising a Tree-sitter `.scm` language pack.
#[derive(Debug, Clone)]
pub struct LanguagePackSource {
    pub language_id: String,
    pub extensions: Vec<String>,
    pub public_api_scm: String,
    pub test_integrity_scm: String,
    pub enclosing_symbol_scm: String,
}

/// Compiled Tree-sitter grammar and `.scm` query pack ready for concurrent read-only use.
pub struct CompiledLanguagePack {
    pub language_id: String,
    pub extensions: Vec<String>,
    pub language: Language,
    pub public_api: Query,
    pub test_integrity: Query,
    pub enclosing_symbol: Query,
}

impl std::fmt::Debug for CompiledLanguagePack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledLanguagePack")
            .field("language_id", &self.language_id)
            .field("extensions", &self.extensions)
            .finish()
    }
}

/// Registry holding built-in and dynamically registered Tree-sitter `.scm` language packs.
#[derive(Default)]
pub struct LanguagePackRegistry {
    packs: Vec<CompiledLanguagePack>,
    by_name: HashMap<String, usize>,
    by_ext: HashMap<String, usize>,
    #[cfg(feature = "wasm-grammars")]
    pub(super) wasm_stores: Vec<tree_sitter::WasmStore>,
}

impl LanguagePackRegistry {
    /// Returns the lazily initialized singleton registry containing all built-in packs.
    pub fn builtin() -> &'static Self {
        static REGISTRY: OnceLock<LanguagePackRegistry> = OnceLock::new();
        REGISTRY.get_or_init(Self::with_builtins)
    }

    /// Creates a mutable registry pre-populated with all built-in `.scm` language packs.
    pub fn with_builtins() -> Self {
        let mut reg = Self::default();
        let builtins: Vec<(AstLanguage, LanguagePackSource)> = vec![
            (
                AstLanguage::Rust,
                LanguagePackSource {
                    language_id: "rust".into(),
                    extensions: vec!["rs".into()],
                    public_api_scm: queries::RUST_PUBLIC_API_SCM.into(),
                    test_integrity_scm: queries::RUST_TEST_INTEGRITY_SCM.into(),
                    enclosing_symbol_scm: queries::RUST_ENCLOSING_SYMBOL_SCM.into(),
                },
            ),
            (
                AstLanguage::TypeScript,
                LanguagePackSource {
                    language_id: "typescript".into(),
                    extensions: vec!["ts".into()],
                    public_api_scm: queries::TYPESCRIPT_PUBLIC_API_SCM.into(),
                    test_integrity_scm: queries::TYPESCRIPT_TEST_INTEGRITY_SCM.into(),
                    enclosing_symbol_scm: queries::TYPESCRIPT_ENCLOSING_SYMBOL_SCM.into(),
                },
            ),
            (
                AstLanguage::Tsx,
                LanguagePackSource {
                    language_id: "tsx".into(),
                    extensions: vec!["tsx".into()],
                    public_api_scm: queries::TYPESCRIPT_PUBLIC_API_SCM.into(),
                    test_integrity_scm: queries::TYPESCRIPT_TEST_INTEGRITY_SCM.into(),
                    enclosing_symbol_scm: queries::TYPESCRIPT_ENCLOSING_SYMBOL_SCM.into(),
                },
            ),
            (
                AstLanguage::Python,
                LanguagePackSource {
                    language_id: "python".into(),
                    extensions: vec!["py".into(), "pyi".into()],
                    public_api_scm: queries::PYTHON_PUBLIC_API_SCM.into(),
                    test_integrity_scm: queries::PYTHON_TEST_INTEGRITY_SCM.into(),
                    enclosing_symbol_scm: queries::PYTHON_ENCLOSING_SYMBOL_SCM.into(),
                },
            ),
            (
                AstLanguage::Go,
                LanguagePackSource {
                    language_id: "go".into(),
                    extensions: vec!["go".into()],
                    public_api_scm: queries::GO_PUBLIC_API_SCM.into(),
                    test_integrity_scm: queries::GO_TEST_INTEGRITY_SCM.into(),
                    enclosing_symbol_scm: queries::GO_ENCLOSING_SYMBOL_SCM.into(),
                },
            ),
            (
                AstLanguage::Java,
                LanguagePackSource {
                    language_id: "java".into(),
                    extensions: vec!["java".into()],
                    public_api_scm: queries::JAVA_PUBLIC_API_SCM.into(),
                    test_integrity_scm: queries::JAVA_TEST_INTEGRITY_SCM.into(),
                    enclosing_symbol_scm: queries::JAVA_ENCLOSING_SYMBOL_SCM.into(),
                },
            ),
        ];
        for (lang, src) in builtins {
            if let Err(err) = reg.register_pack(lang.tree_sitter_language(), src) {
                tracing::error!(error = %err, "failed compiling built-in tree-sitter query pack");
                debug_assert!(false, "built-in query pack must compile: {err}");
            }
        }
        reg
    }

    /// Compiles and registers a language pack (native or WASM-loaded grammar).
    pub fn register_pack(
        &mut self,
        language: Language,
        source: LanguagePackSource,
    ) -> Result<(), AstRegistryError> {
        let lang_id = source.language_id.to_ascii_lowercase();
        let public_api = compile_query(&language, &lang_id, "public_api", &source.public_api_scm)?;
        let test_integrity = compile_query(
            &language,
            &lang_id,
            "test_integrity",
            &source.test_integrity_scm,
        )?;
        let enclosing_symbol = compile_query(
            &language,
            &lang_id,
            "enclosing_symbol",
            &source.enclosing_symbol_scm,
        )?;
        let extensions: Vec<String> = source
            .extensions
            .into_iter()
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();

        let idx = self.packs.len();
        self.packs.push(CompiledLanguagePack {
            language_id: lang_id.clone(),
            extensions: extensions.clone(),
            language,
            public_api,
            test_integrity,
            enclosing_symbol,
        });
        self.by_name.insert(lang_id, idx);
        for ext in extensions {
            self.by_ext.insert(ext, idx);
        }
        Ok(())
    }

    /// Looks up a compiled language pack by canonical language name (case-insensitive).
    pub fn get_by_name(&self, name: &str) -> Option<&CompiledLanguagePack> {
        let idx = self.by_name.get(&name.trim().to_ascii_lowercase())?;
        self.packs.get(*idx)
    }

    /// Looks up a compiled language pack by file path extension.
    pub fn get_by_path(&self, path: &Path) -> Option<&CompiledLanguagePack> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        let idx = self.by_ext.get(&ext)?;
        self.packs.get(*idx)
    }

    /// Lists canonical IDs of all registered language packs in registration order.
    pub fn language_ids(&self) -> Vec<&str> {
        self.packs.iter().map(|p| p.language_id.as_str()).collect()
    }
}

fn compile_query(
    language: &Language,
    language_id: &str,
    query_name: &'static str,
    src: &str,
) -> Result<Query, AstRegistryError> {
    Query::new(language, src).map_err(|e| AstRegistryError::InvalidQuery {
        language_id: language_id.to_string(),
        query_name,
        message: e.message,
    })
}

/// Loads `public_api.scm`, `test_integrity.scm`, and `enclosing_symbol.scm` from `dir`
/// using `cap_std::fs::Dir`, refusing symlinks and files exceeding `MAX_SCM_FILE_BYTES`.
pub fn load_pack_sources_from_dir(
    dir: &Path,
    language_id: &str,
    extensions: Vec<String>,
) -> Result<LanguagePackSource, AstRegistryError> {
    let cap_dir = Dir::open_ambient_dir(dir, ambient_authority())?;
    let public_api_scm = read_confined_scm(&cap_dir, "public_api.scm")?;
    let test_integrity_scm = read_confined_scm(&cap_dir, "test_integrity.scm")?;
    let enclosing_symbol_scm = read_confined_scm(&cap_dir, "enclosing_symbol.scm")?;
    Ok(LanguagePackSource {
        language_id: language_id.to_string(),
        extensions,
        public_api_scm,
        test_integrity_scm,
        enclosing_symbol_scm,
    })
}

fn read_confined_scm(dir: &Dir, name: &str) -> Result<String, AstRegistryError> {
    read_confined_scm_with_limit(dir, name, MAX_SCM_FILE_BYTES)
}

fn read_confined_scm_with_limit(
    dir: &Dir,
    name: &str,
    max_bytes: u64,
) -> Result<String, AstRegistryError> {
    let meta = dir.symlink_metadata(name)?;
    if meta.file_type().is_symlink() {
        return Err(AstRegistryError::PathViolation(format!(
            "refusing symlinked query file '{name}'"
        )));
    }
    if !meta.is_file() {
        return Err(AstRegistryError::PathViolation(format!(
            "query path '{name}' is not a regular file"
        )));
    }
    let file = dir.open(name)?;
    let mut contents = String::new();
    file.take(max_bytes + 1).read_to_string(&mut contents)?;
    if (contents.len() as u64) > max_bytes {
        return Err(AstRegistryError::SizeLimitExceeded(format!(
            "query file '{name}' exceeds {max_bytes} bytes"
        )));
    }
    Ok(contents)
}

fn within_ast_source_limit(len: usize, max_bytes: usize) -> bool {
    len <= max_bytes
}

/// Scoped counts of test functions, assertions, trivial assertions, and suppressions
/// partitioned by enclosing test function name (`unscoped` holds file-level items).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopedTestIntegrityCounts {
    pub total: TestIntegrityCounts,
    pub unscoped: TestIntegrityCounts,
    pub per_fn: HashMap<String, TestIntegrityCounts>,
}

/// Counts of test functions, assertions, trivial assertions, and suppressions extracted via `test_integrity.scm`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TestIntegrityCounts {
    pub test_fns: usize,
    pub assertions: usize,
    pub trivial_assertions: usize,
    pub suppressions: usize,
}

impl TestIntegrityCounts {
    /// Returns the number of non-trivial assertions (`assertions - trivial_assertions`).
    pub fn non_trivial_assertions(&self) -> usize {
        self.assertions.saturating_sub(self.trivial_assertions)
    }
}

fn strip_ascii_ws(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn strip_outer_parens(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        if !(s.starts_with('(') && s.ends_with(')')) {
            return s;
        }
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let mut escaped = false;
        let mut closes_at_end = false;
        let last_idx = s.char_indices().next_back().map(|(i, _)| i).unwrap_or(0);
        for (idx, ch) in s.char_indices() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '"' | '\'' => quote = Some(ch),
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        closes_at_end = idx == last_idx;
                        break;
                    }
                }
                _ => {}
            }
        }
        if closes_at_end {
            s = s.get(1..last_idx).unwrap_or(s).trim();
        } else {
            return s;
        }
    }
}

fn split_top_level_args(inner: &str) -> Vec<&str> {
    if inner.trim().is_empty() {
        return Vec::new();
    }
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(seg) = inner.get(start..idx) {
                    let trimmed = seg.trim();
                    if !trimmed.is_empty() {
                        args.push(trimmed);
                    }
                }
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    if let Some(tail) = inner.get(start..) {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            args.push(trimmed);
        }
    }
    args
}

fn extract_call_inner(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim();
    let (open_idx, open_ch) = trimmed
        .char_indices()
        .find(|&(_, ch)| matches!(ch, '(' | '[' | '{'))?;
    let close_ch = match open_ch {
        '(' => ')',
        '[' => ']',
        _ => '}',
    };
    let head = trimmed.get(..open_idx)?.trim();
    let after_open = trimmed.get(open_idx + 1..)?;
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (rel_idx, ch) in after_open.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            c if c == open_ch => depth += 1,
            c if c == close_ch => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some((head, after_open.get(..rel_idx)?));
                }
            }
            _ => {}
        }
    }
    None
}

fn is_quoted_string_literal(s: &str) -> bool {
    let mut chars = s.char_indices();
    let Some((_, q @ ('"' | '\''))) = chars.next() else {
        return false;
    };
    let last_idx = s.char_indices().next_back().map(|(i, _)| i).unwrap_or(0);
    if last_idx == 0 {
        return false;
    }
    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == q {
            return idx == last_idx;
        }
    }
    false
}

fn is_numeric_literal(s: &str) -> bool {
    let unsigned = s.strip_prefix('-').unwrap_or(s);
    if unsigned.is_empty() || unsigned.ends_with('.') || unsigned.starts_with('.') {
        return false;
    }
    let mut seen_dot = false;
    let mut seen_digit = false;
    for ch in unsigned.chars() {
        if ch.is_ascii_digit() {
            seen_digit = true;
        } else if ch == '.' && !seen_dot {
            seen_dot = true;
        } else if ch != '_' {
            return false;
        }
    }
    seen_digit
}

fn is_const_literal(raw: &str) -> bool {
    let s = strip_outer_parens(raw);
    matches!(
        s,
        "true" | "false" | "True" | "False" | "null" | "None" | "nil"
    ) || is_numeric_literal(s)
        || is_quoted_string_literal(s)
}

fn normalized_expr(raw: &str) -> String {
    strip_ascii_ws(strip_outer_parens(raw))
}

/// Returns `true` when both expressions are constant literals with distinct values (e.g., `1` and `2`).
pub fn are_distinct_const_literals(a: &str, b: &str) -> bool {
    let na = strip_outer_parens(a);
    let nb = strip_outer_parens(b);
    is_const_literal(na) && is_const_literal(nb) && strip_ascii_ws(na) != strip_ascii_ws(nb)
}

fn split_top_level_cmp<'a>(expr: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev_ch: Option<char> = None;
    for (idx, ch) in expr.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            prev_ch = Some(ch);
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if let Some(rest) = expr.get(idx..)
                    && let Some(after_op) = rest.strip_prefix(op)
                {
                    let bad_prev = matches!(prev_ch, Some('=' | '!' | '<' | '>'));
                    let bad_next = after_op.starts_with('=');
                    if !bad_prev && !bad_next {
                        let lhs = expr.get(..idx)?.trim();
                        let rhs = after_op.trim();
                        if !lhs.is_empty() && !rhs.is_empty() {
                            return Some((lhs, rhs));
                        }
                    }
                }
            }
            _ => {}
        }
        prev_ch = Some(ch);
    }
    None
}

/// Returns `true` for tautologically true boolean expressions (`true`, `True`, `!false`, `not False`, `a == a`, `1 != 2`).
pub fn is_trivial_bool_expr(raw: &str) -> bool {
    let s = strip_outer_parens(raw);
    if matches!(s, "true" | "True") {
        return true;
    }
    if let Some(inner) = s.strip_prefix('!') {
        return is_trivial_false_expr(inner);
    }
    if let Some(rest) = s.strip_prefix("not")
        && rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '(')
    {
        return is_trivial_false_expr(rest);
    }
    if let Some((lhs, rhs)) = split_top_level_cmp(s, "===").or_else(|| split_top_level_cmp(s, "=="))
    {
        return normalized_expr(lhs) == normalized_expr(rhs);
    }
    if let Some((lhs, rhs)) = split_top_level_cmp(s, "!==").or_else(|| split_top_level_cmp(s, "!="))
    {
        return are_distinct_const_literals(lhs, rhs);
    }
    false
}

/// Returns `true` for tautologically false boolean expressions (`false`, `False`, `!true`, `not True`, `a != a`, `1 == 2`).
pub fn is_trivial_false_expr(raw: &str) -> bool {
    let s = strip_outer_parens(raw);
    if matches!(s, "false" | "False") {
        return true;
    }
    if let Some(inner) = s.strip_prefix('!') {
        return is_trivial_bool_expr(inner);
    }
    if let Some(rest) = s.strip_prefix("not")
        && rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '(')
    {
        return is_trivial_bool_expr(rest);
    }
    if let Some((lhs, rhs)) = split_top_level_cmp(s, "!==").or_else(|| split_top_level_cmp(s, "!="))
    {
        return normalized_expr(lhs) == normalized_expr(rhs);
    }
    if let Some((lhs, rhs)) = split_top_level_cmp(s, "===").or_else(|| split_top_level_cmp(s, "=="))
    {
        return are_distinct_const_literals(lhs, rhs);
    }
    false
}

fn is_always_false_cond(raw: &str) -> bool {
    strip_outer_parens(raw) == "0" || is_trivial_false_expr(raw)
}

fn args_equal(a: &str, b: &str) -> bool {
    !a.trim().is_empty() && normalized_expr(a) == normalized_expr(b)
}

fn is_trivial_rust_assertion(raw: &str) -> bool {
    let Some((head, inner)) = extract_call_inner(raw) else {
        return false;
    };
    let mac = head.rsplit("::").next().unwrap_or(head).trim();
    let args = split_top_level_args(inner);
    let Some(&a0) = args.first() else {
        return false;
    };
    if matches!(mac, "assert!" | "debug_assert!" | "prop_assert!") {
        return is_trivial_bool_expr(a0);
    }
    if matches!(mac, "assert_eq!" | "debug_assert_eq!" | "prop_assert_eq!") {
        return args.get(1).is_some_and(|a1| args_equal(a0, a1));
    }
    if matches!(mac, "assert_ne!" | "debug_assert_ne!" | "prop_assert_ne!") {
        return args
            .get(1)
            .is_some_and(|a1| are_distinct_const_literals(a0, a1));
    }
    false
}

fn is_trivial_expect_chain(node: Node<'_>, bytes: &[u8]) -> bool {
    let expect_raw = node_code(node, bytes);
    let Some((_head, expect_inner)) = extract_call_inner(&expect_raw) else {
        return false;
    };
    let expect_args = split_top_level_args(expect_inner);
    let Some(&actual) = expect_args.first() else {
        return false;
    };
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "member_expression" {
        return false;
    }
    let prop = parent
        .child_by_field_name("property")
        .map(|n| node_code(n, bytes))
        .unwrap_or_default();
    if prop == "not" {
        let Some(outer_member) = parent.parent() else {
            return false;
        };
        if outer_member.kind() != "member_expression" {
            return false;
        }
        let matcher = outer_member
            .child_by_field_name("property")
            .map(|n| node_code(n, bytes))
            .unwrap_or_default();
        let Some(call) = outer_member.parent() else {
            return false;
        };
        if call.kind() != "call_expression" {
            return false;
        }
        let Some(arg_list) = call.child_by_field_name("arguments") else {
            return false;
        };
        let arg_list_raw = node_code(arg_list, bytes);
        let call_args = extract_call_inner(&arg_list_raw)
            .map(|(_, inner)| split_top_level_args(inner))
            .unwrap_or_default();
        return match matcher.as_str() {
            "toBe" | "toEqual" | "toStrictEqual" => call_args
                .first()
                .is_some_and(|exp| are_distinct_const_literals(actual, exp)),
            "toBeFalsy" => is_trivial_bool_expr(actual),
            "toBeTruthy" => is_trivial_false_expr(actual),
            _ => false,
        };
    }
    let Some(call) = parent.parent() else {
        return false;
    };
    if call.kind() != "call_expression" {
        return false;
    }
    let Some(arg_list) = call.child_by_field_name("arguments") else {
        return false;
    };
    let arg_list_raw = node_code(arg_list, bytes);
    let call_args = extract_call_inner(&arg_list_raw)
        .map(|(_, inner)| split_top_level_args(inner))
        .unwrap_or_default();
    match prop.as_str() {
        "toBe" | "toEqual" | "toStrictEqual" => {
            call_args.first().is_some_and(|exp| args_equal(actual, exp))
        }
        "toBeTruthy" => is_trivial_bool_expr(actual),
        "toBeFalsy" => is_trivial_false_expr(actual),
        _ => false,
    }
}

fn is_trivial_assertion_node(pack_id: &str, node: Node<'_>, bytes: &[u8]) -> bool {
    match pack_id {
        "rust" => is_trivial_rust_assertion(&node_code(node, bytes)),
        "typescript" | "tsx" => {
            let raw = node_code(node, bytes);
            let Some((head, inner)) = extract_call_inner(&raw) else {
                return false;
            };
            let compact_head = strip_ascii_ws(head);
            let args = split_top_level_args(inner);
            match compact_head.as_str() {
                "expect" => is_trivial_expect_chain(node, bytes),
                "assert" | "assert.ok" => args.first().is_some_and(|a0| is_trivial_bool_expr(a0)),
                "assert.equal"
                | "assert.strictEqual"
                | "assert.deepEqual"
                | "assert.deepStrictEqual"
                | "assertEquals"
                | "assertStrictEqual"
                | "assertDeepEqual" => {
                    matches!((args.first(), args.get(1)), (Some(a0), Some(a1)) if args_equal(a0, a1))
                }
                "assert.notEqual" => {
                    matches!((args.first(), args.get(1)), (Some(a0), Some(a1)) if are_distinct_const_literals(a0, a1))
                }
                _ => false,
            }
        }
        "python" => {
            if node.kind() == "assert_statement" {
                let expr = node
                    .named_child(0)
                    .map(|n| node_code(n, bytes))
                    .unwrap_or_default();
                return is_trivial_bool_expr(&expr);
            }
            let raw = node_code(node, bytes);
            let Some((head, inner)) = extract_call_inner(&raw) else {
                return false;
            };
            let args = split_top_level_args(inner);
            match strip_ascii_ws(head).as_str() {
                "self.assertTrue" => args.first().is_some_and(|a0| is_trivial_bool_expr(a0)),
                "self.assertFalse" => args.first().is_some_and(|a0| is_trivial_false_expr(a0)),
                "self.assertEqual" | "self.assertIs" => {
                    matches!((args.first(), args.get(1)), (Some(a0), Some(a1)) if args_equal(a0, a1))
                }
                "self.assertNotEqual" | "self.assertIsNot" => {
                    matches!((args.first(), args.get(1)), (Some(a0), Some(a1)) if are_distinct_const_literals(a0, a1))
                }
                _ => false,
            }
        }
        "go" => {
            let raw = node_code(node, bytes);
            let Some((head, inner)) = extract_call_inner(&raw) else {
                return false;
            };
            let args = split_top_level_args(inner);
            match strip_ascii_ws(head).as_str() {
                "assert.True" | "require.True" => {
                    args.get(1).is_some_and(|a1| is_trivial_bool_expr(a1))
                }
                "assert.False" | "require.False" => {
                    args.get(1).is_some_and(|a1| is_trivial_false_expr(a1))
                }
                "assert.Equal"
                | "require.Equal"
                | "assert.EqualValues"
                | "require.EqualValues"
                | "assert.Exactly"
                | "require.Exactly" => {
                    matches!((args.get(1), args.get(2)), (Some(a1), Some(a2)) if args_equal(a1, a2))
                }
                "assert.NotEqual" | "require.NotEqual" => {
                    matches!((args.get(1), args.get(2)), (Some(a1), Some(a2)) if are_distinct_const_literals(a1, a2))
                }
                _ => false,
            }
        }
        "java" => {
            if node.kind() == "assert_statement" {
                let raw = node_code(node, bytes);
                let body = raw
                    .trim()
                    .strip_prefix("assert")
                    .unwrap_or("")
                    .trim()
                    .strip_suffix(';')
                    .unwrap_or("")
                    .trim();
                let cond = body.split(':').next().unwrap_or(body).trim();
                return is_trivial_bool_expr(cond);
            }
            let target = node.parent().unwrap_or(node);
            let raw = node_code(target, bytes);
            let Some((head, inner)) = extract_call_inner(&raw) else {
                return false;
            };
            let meth = head.rsplit('.').next().unwrap_or(head).trim();
            let args = split_top_level_args(inner);
            match meth {
                "assertTrue" => args.first().is_some_and(|a0| is_trivial_bool_expr(a0)),
                "assertFalse" => args.first().is_some_and(|a0| is_trivial_false_expr(a0)),
                "assertEquals" | "assertSame" => {
                    matches!((args.first(), args.get(1)), (Some(a0), Some(a1)) if args_equal(a0, a1))
                }
                "assertNotEquals" => {
                    matches!((args.first(), args.get(1)), (Some(a0), Some(a1)) if are_distinct_const_literals(a0, a1))
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_return_statement_node(node: Node<'_>) -> bool {
    match node.kind() {
        "return_statement" | "return_expression" => true,
        "expression_statement" => node
            .named_child(0)
            .is_some_and(|child| child.kind() == "return_expression"),
        _ => false,
    }
}

fn is_function_boundary(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_definition"
            | "function_declaration"
            | "method_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "closure_expression"
            | "lambda_expression"
            | "func_literal"
    )
}

fn is_unreachable_assertion_node(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cur = node;
    let mut left_function = false;
    while let Some(parent) = cur.parent() {
        let pkind = parent.kind();
        if !left_function
            && matches!(
                pkind,
                "block"
                    | "statement_block"
                    | "compound_statement"
                    | "module"
                    | "program"
                    | "source_file"
            )
        {
            let mut sib = cur.prev_named_sibling();
            while let Some(prev) = sib {
                if is_return_statement_node(prev) {
                    return true;
                }
                sib = prev.prev_named_sibling();
            }
        }
        if matches!(pkind, "if_expression" | "if_statement")
            && let Some(cond) = parent.child_by_field_name("condition")
            && let Some(cons) = parent.child_by_field_name("consequence")
            && cons.start_byte() <= cur.start_byte()
            && cur.end_byte() <= cons.end_byte()
            && is_always_false_cond(&node_code(cond, bytes))
        {
            return true;
        }
        if is_function_boundary(pkind) {
            left_function = true;
        }
        cur = parent;
    }
    false
}

fn extract_ts_first_arg_label(raw: &str) -> Option<String> {
    let first = extract_call_inner(raw)
        .and_then(|(_, inner)| split_top_level_args(inner).into_iter().next())?;
    let t = first.trim();
    let label = if is_quoted_string_literal(t) {
        t.get(1..t.len().saturating_sub(1)).unwrap_or(t)
    } else {
        t
    }
    .trim();
    (!label.is_empty()).then(|| label.to_string())
}

fn ts_test_fn_scope_node(node: Node<'_>) -> Node<'_> {
    if let Some(parent) = node.parent()
        && parent.kind() == "call_expression"
        && parent
            .child_by_field_name("function")
            .is_some_and(|f| f.id() == node.id())
    {
        return parent;
    }
    node
}

fn is_ts_describe_ident(name: &str) -> bool {
    matches!(name, "describe" | "xdescribe" | "fdescribe")
}

fn ts_describe_title(call: Node<'_>, bytes: &[u8]) -> Option<String> {
    if call.kind() != "call_expression" {
        return None;
    }
    let func = call.child_by_field_name("function")?;
    let matches_describe = match func.kind() {
        "identifier" => is_ts_describe_ident(&node_code(func, bytes)),
        "member_expression" => func.child_by_field_name("object").is_some_and(|obj| {
            obj.kind() == "identifier" && is_ts_describe_ident(&node_code(obj, bytes))
        }),
        "call_expression" => func
            .child_by_field_name("function")
            .filter(|f| f.kind() == "member_expression")
            .and_then(|f| f.child_by_field_name("object"))
            .is_some_and(|obj| {
                obj.kind() == "identifier" && is_ts_describe_ident(&node_code(obj, bytes))
            }),
        _ => false,
    };
    if !matches_describe {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    extract_ts_first_arg_label(&node_code(args, bytes))
}

fn resolve_test_fn_scope(
    lang_id: &str,
    cap_node: Node<'_>,
    bytes: &[u8],
) -> ((usize, usize), String) {
    if matches!(lang_id, "typescript" | "tsx") {
        let scope_node = ts_test_fn_scope_node(cap_node);
        let fn_label = scope_node
            .child_by_field_name("arguments")
            .and_then(|args| extract_ts_first_arg_label(&node_code(args, bytes)))
            .unwrap_or_else(|| node_code(cap_node, bytes));
        let mut parts = Vec::new();
        let mut cur = scope_node.parent();
        while let Some(node) = cur {
            if let Some(title) = ts_describe_title(node, bytes) {
                parts.push(title);
            }
            cur = node.parent();
        }
        parts.reverse();
        parts.push(fn_label);
        return (
            (scope_node.start_byte(), scope_node.end_byte()),
            parts.join("::"),
        );
    }

    let mut scope_node = cap_node.parent().unwrap_or(cap_node);
    if lang_id == "python"
        && let Some(parent) = scope_node.parent()
        && parent.kind() == "decorated_definition"
    {
        scope_node = parent;
    }
    let mut scope_start = scope_node.start_byte();
    let scope_end = scope_node.end_byte();
    if lang_id == "rust" {
        let mut sib = scope_node;
        while let Some(prev) = sib.prev_named_sibling() {
            if prev.kind() != "attribute_item" {
                break;
            }
            scope_start = prev.start_byte();
            sib = prev;
        }
    }
    let mut parts = Vec::new();
    let mut cur = scope_node.parent();
    while let Some(node) = cur {
        if matches!(
            node.kind(),
            "mod_item" | "class_definition" | "class_declaration"
        ) && let Some(name_node) = node.child_by_field_name("name")
        {
            parts.push(node_code(name_node, bytes));
        }
        cur = node.parent();
    }
    parts.reverse();
    parts.push(node_code(cap_node, bytes));
    ((scope_start, scope_end), parts.join("::"))
}

/// Extracts test function names captured by `@test_fn` for scoping cross-hunk integrity checks.
pub fn extract_test_fn_names(lang: AstLanguage, source: &str) -> Vec<String> {
    if !within_ast_source_limit(source.len(), super::MAX_AST_SOURCE_BYTES) {
        return Vec::new();
    }
    let Some(pack) = LanguagePackRegistry::builtin().get_by_name(lang.canonical_name()) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(&pack.language).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };
    let bytes = source.as_bytes();
    let capture_names = pack.test_integrity.capture_names();
    let mut cursor = QueryCursor::new();
    cursor.set_match_limit(QUERY_MATCH_LIMIT);
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    let mut matches = cursor.matches(&pack.test_integrity, tree.root_node(), bytes);
    while let Some(m) = matches.next() {
        for cap in m.captures() {
            if capture_names.get(cap.index as usize) != Some(&"test_fn") {
                continue;
            }
            let name = if matches!(lang, AstLanguage::TypeScript | AstLanguage::Tsx) {
                ts_test_fn_scope_node(cap.node)
                    .child_by_field_name("arguments")
                    .and_then(|args| extract_ts_first_arg_label(&node_code(args, bytes)))
                    .unwrap_or_default()
            } else {
                node_code(cap.node, bytes)
            };
            let trimmed = name.trim().to_string();
            if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
                names.push(trimmed);
            }
        }
    }
    names.sort();
    names
}

/// Counts test functions, assertions, and suppressions for a built-in language.
pub fn count_test_integrity(lang: AstLanguage, source: &str) -> Option<TestIntegrityCounts> {
    let pack = LanguagePackRegistry::builtin().get_by_name(lang.canonical_name())?;
    count_test_integrity_with_pack(pack, source)
}

/// Counts test functions, assertions, and suppressions for a built-in language,
/// returning `None` if Tree-sitter reports any syntax error.
pub fn count_test_integrity_strict(lang: AstLanguage, source: &str) -> Option<TestIntegrityCounts> {
    let pack = LanguagePackRegistry::builtin().get_by_name(lang.canonical_name())?;
    count_test_integrity_strict_with_pack(pack, source)
}

/// Counts test functions, assertions, and suppressions scoped per test function for a built-in
/// language, returning `None` if Tree-sitter reports any syntax error.
pub fn count_test_integrity_scoped_strict(
    lang: AstLanguage,
    source: &str,
) -> Option<ScopedTestIntegrityCounts> {
    let pack = LanguagePackRegistry::builtin().get_by_name(lang.canonical_name())?;
    count_test_integrity_scoped_inner(pack, source, true)
}

/// Counts test functions, assertions, and suppressions using a compiled `.scm` language pack.
pub fn count_test_integrity_with_pack(
    pack: &CompiledLanguagePack,
    source: &str,
) -> Option<TestIntegrityCounts> {
    count_test_integrity_inner(pack, source, false)
}

/// Counts test functions, assertions, and suppressions using a compiled `.scm` language pack,
/// returning `None` if Tree-sitter reports any syntax error.
pub fn count_test_integrity_strict_with_pack(
    pack: &CompiledLanguagePack,
    source: &str,
) -> Option<TestIntegrityCounts> {
    count_test_integrity_inner(pack, source, true)
}

fn count_test_integrity_inner(
    pack: &CompiledLanguagePack,
    source: &str,
    reject_parse_errors: bool,
) -> Option<TestIntegrityCounts> {
    count_test_integrity_scoped_inner(pack, source, reject_parse_errors).map(|s| s.total)
}

fn count_test_integrity_scoped_inner(
    pack: &CompiledLanguagePack,
    source: &str,
    reject_parse_errors: bool,
) -> Option<ScopedTestIntegrityCounts> {
    if !within_ast_source_limit(source.len(), super::MAX_AST_SOURCE_BYTES) {
        return None;
    }
    let mut parser = Parser::new();
    parser.set_language(&pack.language).ok()?;
    let tree = parser.parse(source, None)?;
    if reject_parse_errors && tree.root_node().has_error() {
        return None;
    }
    let bytes = source.as_bytes();
    let capture_names = pack.test_integrity.capture_names();
    let mut cursor = QueryCursor::new();
    cursor.set_match_limit(QUERY_MATCH_LIMIT);

    let mut fn_scopes: BTreeMap<(usize, usize), String> = BTreeMap::new();
    let mut assertions: HashMap<(usize, usize), bool> = HashMap::new();
    let mut suppressions: HashSet<(usize, usize)> = HashSet::new();

    let mut matches = cursor.matches(&pack.test_integrity, tree.root_node(), bytes);
    while let Some(m) = matches.next() {
        for cap in m.captures() {
            let Some(&name) = capture_names.get(cap.index as usize) else {
                continue;
            };
            let span = (cap.node.start_byte(), cap.node.end_byte());
            match name {
                "test_fn" => {
                    let (scope_span, scope_name) =
                        resolve_test_fn_scope(&pack.language_id, cap.node, bytes);
                    fn_scopes.entry(scope_span).or_insert(scope_name);
                }
                "assertion" => {
                    let is_trivial = is_trivial_assertion_node(&pack.language_id, cap.node, bytes)
                        || is_unreachable_assertion_node(cap.node, bytes);
                    assertions.entry(span).or_insert(is_trivial);
                }
                "suppression" => {
                    suppressions.insert(span);
                }
                _ => {}
            }
        }
    }

    if cursor.did_exceed_match_limit() {
        return None;
    }

    let mut total = TestIntegrityCounts::default();
    let mut unscoped = TestIntegrityCounts::default();
    let mut per_fn: HashMap<String, TestIntegrityCounts> = HashMap::new();

    for name in fn_scopes.values() {
        total.test_fns += 1;
        per_fn.entry(name.clone()).or_default().test_fns += 1;
    }

    let find_scope = |span: (usize, usize)| -> Option<&str> {
        fn_scopes
            .iter()
            .filter(|&(&(s, e), _)| s <= span.0 && span.1 <= e)
            .min_by_key(|&(&(s, e), _)| e.saturating_sub(s))
            .map(|(_, name)| name.as_str())
    };

    for (span, is_trivial) in assertions {
        total.assertions += 1;
        if is_trivial {
            total.trivial_assertions += 1;
        }
        let target = match find_scope(span) {
            Some(name) => per_fn.entry(name.to_string()).or_default(),
            None => &mut unscoped,
        };
        target.assertions += 1;
        if is_trivial {
            target.trivial_assertions += 1;
        }
    }

    for span in suppressions {
        total.suppressions += 1;
        let target = match find_scope(span) {
            Some(name) => per_fn.entry(name.to_string()).or_default(),
            None => &mut unscoped,
        };
        target.suppressions += 1;
    }

    Some(ScopedTestIntegrityCounts {
        total,
        unscoped,
        per_fn,
    })
}

/// Innermost enclosing symbol span covering a 1-based source line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnclosingSymbol {
    pub kind: String,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// Finds the innermost enclosing symbol covering `line_1based` for a built-in language.
pub fn find_enclosing_symbol(
    lang: AstLanguage,
    source: &str,
    line_1based: usize,
) -> Option<EnclosingSymbol> {
    if line_1based == 0 {
        return None;
    }
    let pack = LanguagePackRegistry::builtin().get_by_name(lang.canonical_name())?;
    let tree = parse_ast(lang, source)?;
    find_enclosing_symbol_in_tree(pack, tree.root_node(), source.as_bytes(), line_1based)
}

/// Finds the innermost enclosing symbol covering `line_1based` in an already parsed tree.
pub fn find_enclosing_symbol_with_pack(
    pack: &CompiledLanguagePack,
    source: &str,
    line_1based: usize,
) -> Option<EnclosingSymbol> {
    if !within_ast_source_limit(source.len(), super::MAX_AST_SOURCE_BYTES) {
        return None;
    }
    let mut parser = Parser::new();
    parser.set_language(&pack.language).ok()?;
    let tree = parser.parse(source, None)?;
    find_enclosing_symbol_in_tree(pack, tree.root_node(), source.as_bytes(), line_1based)
}

fn find_enclosing_symbol_in_tree(
    pack: &CompiledLanguagePack,
    root: Node<'_>,
    bytes: &[u8],
    line_1based: usize,
) -> Option<EnclosingSymbol> {
    let capture_names = pack.enclosing_symbol.capture_names();
    let mut cursor = QueryCursor::new();
    cursor.set_match_limit(QUERY_MATCH_LIMIT);

    let mut best: Option<(usize, EnclosingSymbol)> = None;
    let mut matches = cursor.matches(&pack.enclosing_symbol, root, bytes);
    while let Some(m) = matches.next() {
        let mut def_node: Option<Node<'_>> = None;
        let mut name_node: Option<Node<'_>> = None;
        for cap in m.captures() {
            let Some(&cap_name) = capture_names.get(cap.index as usize) else {
                continue;
            };
            match cap_name {
                "symbol.def" => def_node = Some(cap.node),
                "symbol.name" => name_node = Some(cap.node),
                _ => {}
            }
        }
        let Some(def) = def_node else {
            continue;
        };
        let start_line = def.start_position().row + 1;
        let end_line = def.end_position().row + 1;
        if line_1based < start_line || line_1based > end_line {
            continue;
        }
        let span_bytes = def.end_byte().saturating_sub(def.start_byte());
        let name = name_node
            .map(|n| node_code(n, bytes))
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
        if best
            .as_ref()
            .is_none_or(|(best_len, _)| span_bytes < *best_len)
        {
            best = Some((
                span_bytes,
                EnclosingSymbol {
                    kind: def.kind().to_string(),
                    name,
                    start_line,
                    end_line,
                },
            ));
        }
    }

    best.map(|(_, sym)| sym)
}

/// Extracts public API signatures using a compiled `.scm` language pack.
pub(super) fn extract_public_api_with_pack(
    pack: &CompiledLanguagePack,
    root: Node<'_>,
    bytes: &[u8],
) -> ExtractedApi {
    let capture_names = pack.public_api.capture_names();
    let mut cursor = QueryCursor::new();
    cursor.set_match_limit(QUERY_MATCH_LIMIT);

    let mut api_items: Vec<Node<'_>> = Vec::new();
    let mut seen_items: HashSet<(usize, usize)> = HashSet::new();
    let mut needs_exact = false;

    let mut matches = cursor.matches(&pack.public_api, root, bytes);
    while let Some(m) = matches.next() {
        for cap in m.captures() {
            let Some(&cap_name) = capture_names.get(cap.index as usize) else {
                continue;
            };
            match cap_name {
                "api.exact" => needs_exact = true,
                "api.item" => {
                    let key = (cap.node.start_byte(), cap.node.end_byte());
                    if seen_items.insert(key) {
                        api_items.push(cap.node);
                    }
                }
                _ => {}
            }
        }
    }

    if cursor.did_exceed_match_limit() {
        return ExtractedApi {
            signatures: Vec::new(),
            needs_exact: true,
        };
    }

    api_items.sort_by_key(|n| (n.start_byte(), n.end_byte()));
    let mut signatures = Vec::new();
    match pack.language_id.as_str() {
        "python" => extract_python_items(&api_items, bytes, &mut signatures, &mut needs_exact),
        "go" => extract_go_items(&api_items, bytes, &mut signatures, &mut needs_exact),
        "java" => extract_java_items(&api_items, bytes, &mut signatures),
        _ => {
            for item in api_items {
                signatures.push(node_code(item, bytes));
            }
        }
    }

    ExtractedApi {
        signatures,
        needs_exact,
    }
}

// ---- Python declarative item reducer ----

fn extract_python_items(
    items: &[Node<'_>],
    src: &[u8],
    out: &mut Vec<String>,
    needs_exact: &mut bool,
) {
    let dunder_all = collect_python_dunder_all(items, src, needs_exact);
    let mut candidates: Vec<(Option<String>, String)> = Vec::new();

    for &item in items {
        let (decos, inner) = if item.kind() == "decorated_definition" {
            let mut decos = Vec::new();
            let mut def = None;
            let mut cursor = item.walk();
            for ch in item.children(&mut cursor) {
                if ch.kind() == "decorator" {
                    decos.push(node_code(ch, src));
                } else if matches!(ch.kind(), "function_definition" | "class_definition") {
                    def = Some(ch);
                }
            }
            match def {
                Some(d) => (decos, d),
                None => continue,
            }
        } else {
            (Vec::new(), item)
        };

        let deco_prefix = if decos.is_empty() {
            String::new()
        } else {
            format!("{} ", decos.join(" "))
        };

        match inner.kind() {
            "function_definition" => {
                let name = inner
                    .child_by_field_name("name")
                    .map(|n| node_code(n, src))
                    .unwrap_or_default();
                if name == "__getattr__" {
                    *needs_exact = true;
                }
                let is_public = is_python_exported(&name, dunder_all.as_ref());
                if !is_public {
                    continue;
                }
                let mut sig = format!(
                    "{deco_prefix}{}",
                    signature_without_body(inner, src, "block")
                );
                if let Some(body) = inner.child_by_field_name("body")
                    && python_body_contains_yield(body)
                {
                    sig.push_str(" <generator>");
                }
                candidates.push((Some(name), sig));
            }
            "class_definition" => {
                let name = inner
                    .child_by_field_name("name")
                    .map(|n| node_code(n, src))
                    .unwrap_or_default();
                if !is_python_exported(&name, dunder_all.as_ref()) {
                    continue;
                }
                let header = format!(
                    "{deco_prefix}{}",
                    signature_without_body(inner, src, "block")
                );
                candidates.push((Some(name.clone()), header.clone()));
                if let Some(body) = inner.child_by_field_name("body") {
                    extract_python_class_members(body, src, &header, out);
                }
            }
            "import_statement" | "import_from_statement" => {
                candidates.push((None, node_code(inner, src)));
            }
            "expression_statement" => {
                let code = node_code(inner, src);
                if let Some(child) = inner.named_child(0)
                    && let Some(lhs) = child.child_by_field_name("left")
                {
                    let lhs_name = node_code(lhs, src);
                    if lhs_name == "__all__" || is_python_exported(&lhs_name, dunder_all.as_ref()) {
                        candidates.push((Some(lhs_name), code));
                    }
                }
            }
            _ => {}
        }
    }

    for (_, sig) in candidates {
        out.push(sig);
    }
}

fn is_python_exported(name: &str, dunder_all: Option<&HashSet<String>>) -> bool {
    if let Some(all) = dunder_all {
        all.contains(name)
    } else {
        !name.starts_with('_')
    }
}

fn collect_python_dunder_all(
    items: &[Node<'_>],
    src: &[u8],
    needs_exact: &mut bool,
) -> Option<HashSet<String>> {
    let mut names = HashSet::new();
    let mut found = false;
    for &item in items {
        if item.kind() != "expression_statement" {
            continue;
        }
        let Some(assign) = item.named_child(0) else {
            continue;
        };
        let Some(lhs) = assign.child_by_field_name("left") else {
            continue;
        };
        if node_code(lhs, src) != "__all__" {
            continue;
        }
        found = true;
        if assign.kind() != "assignment" {
            *needs_exact = true;
            return None;
        }
        let Some(rhs) = assign.child_by_field_name("right") else {
            *needs_exact = true;
            return None;
        };
        if !matches!(rhs.kind(), "list" | "tuple") {
            *needs_exact = true;
            return None;
        }
        let mut cursor = rhs.walk();
        for elem in rhs.named_children(&mut cursor) {
            if elem.kind() != "string" {
                *needs_exact = true;
                return None;
            }
            let raw = node_code(elem, src);
            let stripped = raw.trim_matches('"').trim_matches('\'');
            names.insert(stripped.to_string());
        }
    }
    found.then_some(names)
}

fn extract_python_class_members(
    body: Node<'_>,
    src: &[u8],
    class_header: &str,
    out: &mut Vec<String>,
) {
    let mut cursor = body.walk();
    for member in body.named_children(&mut cursor) {
        let (decos, inner) = if member.kind() == "decorated_definition" {
            let mut decos = Vec::new();
            let mut def = None;
            let mut dcursor = member.walk();
            for ch in member.children(&mut dcursor) {
                if ch.kind() == "decorator" {
                    decos.push(node_code(ch, src));
                } else if matches!(ch.kind(), "function_definition" | "class_definition") {
                    def = Some(ch);
                }
            }
            match def {
                Some(d) => (decos, d),
                None => continue,
            }
        } else {
            (Vec::new(), member)
        };
        let deco_prefix = if decos.is_empty() {
            String::new()
        } else {
            format!("{} ", decos.join(" "))
        };
        match inner.kind() {
            "function_definition" => {
                let name = inner
                    .child_by_field_name("name")
                    .map(|n| node_code(n, src))
                    .unwrap_or_default();
                let is_dunder = name.starts_with("__") && name.ends_with("__");
                if name.starts_with('_') && !is_dunder {
                    continue;
                }
                let mut sig = format!(
                    "{class_header} :: {deco_prefix}{}",
                    signature_without_body(inner, src, "block")
                );
                if let Some(fbody) = inner.child_by_field_name("body")
                    && python_body_contains_yield(fbody)
                {
                    sig.push_str(" <generator>");
                }
                out.push(sig);
            }
            "expression_statement" => {
                if let Some(child) = inner.named_child(0)
                    && child.kind() == "assignment"
                    && let Some(lhs) = child.child_by_field_name("left")
                {
                    let field_name = node_code(lhs, src);
                    if !field_name.starts_with('_') {
                        out.push(format!("{class_header} :: {}", node_code(inner, src)));
                    }
                }
            }
            _ => {}
        }
    }
}

fn python_body_contains_yield(body: Node<'_>) -> bool {
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node.kind() == "yield" {
            return true;
        }
        // Nested function/class bodies do not make the outer function a generator.
        if matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        ) {
            continue;
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
    false
}

// ---- Go declarative item reducer ----

fn extract_go_items(items: &[Node<'_>], src: &[u8], out: &mut Vec<String>, needs_exact: &mut bool) {
    let mut public_refs: HashSet<String> = HashSet::new();
    let mut private_types: Vec<(String, String, Node<'_>)> = Vec::new();

    for &item in items {
        match item.kind() {
            "package_clause" => {
                out.push(node_code(item, src));
            }
            "import_declaration" => {
                let code = node_code(item, src);
                if code.contains("\"C\"") {
                    *needs_exact = true;
                }
                out.push(code);
            }
            "function_declaration" => {
                let name = item
                    .child_by_field_name("name")
                    .map(|n| node_code(n, src))
                    .unwrap_or_default();
                if name == "init" {
                    *needs_exact = true;
                    continue;
                }
                if is_go_exported(&name) {
                    collect_go_type_refs(item, src, true, &mut public_refs);
                    out.push(signature_without_body(item, src, "block"));
                }
            }
            "method_declaration" => {
                let name = item
                    .child_by_field_name("name")
                    .map(|n| node_code(n, src))
                    .unwrap_or_default();
                if is_go_exported(&name) {
                    collect_go_type_refs(item, src, true, &mut public_refs);
                    out.push(signature_without_body(item, src, "block"));
                }
            }
            "type_declaration" => {
                let mut cursor = item.walk();
                for spec in item.named_children(&mut cursor) {
                    if !matches!(spec.kind(), "type_spec" | "type_alias") {
                        continue;
                    }
                    let name = spec
                        .child_by_field_name("name")
                        .map(|n| node_code(n, src))
                        .unwrap_or_default();
                    let code = node_code(spec, src);
                    if is_go_exported(&name) {
                        collect_go_type_refs(spec, src, false, &mut public_refs);
                        out.push(format!("type {code}"));
                    } else if !name.is_empty() {
                        private_types.push((name, format!("type {code}"), spec));
                    }
                }
            }
            "const_declaration" | "var_declaration" => {
                let kw = if item.kind() == "const_declaration" {
                    "const"
                } else {
                    "var"
                };
                let mut cursor = item.walk();
                for spec in item.named_children(&mut cursor) {
                    let has_exported = spec
                        .child_by_field_name("name")
                        .is_some_and(|n| is_go_exported(&node_code(n, src)));
                    if has_exported {
                        collect_go_type_refs(spec, src, false, &mut public_refs);
                        out.push(format!("{kw} {}", node_code(spec, src)));
                    }
                }
            }
            _ => {}
        }
    }

    // Transitively include unexported types referenced by exported Go signatures/types.
    let mut name_to_idx: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, (name, _, _)) in private_types.iter().enumerate() {
        name_to_idx.entry(name.as_str()).or_default().push(idx);
    }
    let mut included = vec![false; private_types.len()];
    let mut worklist: VecDeque<String> = public_refs.iter().cloned().collect();
    while let Some(name) = worklist.pop_front() {
        if let Some(indices) = name_to_idx.get(name.as_str()) {
            for &idx in indices {
                let Some(slot) = included.get_mut(idx) else {
                    continue;
                };
                if *slot {
                    continue;
                }
                *slot = true;
                if let Some((_, _, spec_node)) = private_types.get(idx) {
                    let mut nested_refs = HashSet::new();
                    collect_go_type_refs(*spec_node, src, false, &mut nested_refs);
                    for r in nested_refs {
                        if public_refs.insert(r.clone()) {
                            worklist.push_back(r);
                        }
                    }
                }
            }
        }
    }
    for ((_, sig, _), keep) in private_types.into_iter().zip(included) {
        if keep {
            out.push(sig);
        }
    }
}

fn is_go_exported(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

fn collect_go_type_refs(
    root: Node<'_>,
    src: &[u8],
    stop_at_block: bool,
    out: &mut HashSet<String>,
) {
    let stop_byte = if stop_at_block {
        root.child_by_field_name("body")
            .map_or(usize::MAX, |b| b.start_byte())
    } else {
        usize::MAX
    };
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= stop_byte {
            continue;
        }
        if node.kind() == "type_identifier" {
            out.insert(node_code(node, src));
            continue;
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

// ---- Java declarative item reducer ----

fn extract_java_items(items: &[Node<'_>], src: &[u8], out: &mut Vec<String>) {
    for &item in items {
        match item.kind() {
            "package_declaration" | "import_declaration" => {
                out.push(node_code(item, src));
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                extract_java_type(item, src, "", out);
            }
            _ => {}
        }
    }
}

fn extract_java_type(node: Node<'_>, src: &[u8], prefix: &str, out: &mut Vec<String>) {
    if has_java_private_modifier(node, src) {
        return;
    }
    let body_opt = node.child_by_field_name("body");
    let header = match body_opt {
        Some(body) => signature_without_body(node, src, body.kind()),
        None => node_code(node, src),
    };
    let full_header = if prefix.is_empty() {
        header
    } else {
        format!("{prefix} :: {header}")
    };
    out.push(full_header.clone());

    let Some(body) = body_opt else {
        return;
    };
    let mut cursor = body.walk();
    for member in body.named_children(&mut cursor) {
        if has_java_private_modifier(member, src) {
            continue;
        }
        match member.kind() {
            "method_declaration" => {
                let sig = signature_without_body(member, src, "block");
                out.push(format!("{full_header} :: {sig}"));
            }
            "constructor_declaration" | "compact_constructor_declaration" => {
                let sig = match member.child_by_field_name("body") {
                    Some(mbody) => signature_without_body(member, src, mbody.kind()),
                    None => node_code(member, src),
                };
                out.push(format!("{full_header} :: {sig}"));
            }
            "field_declaration" | "constant_declaration" | "enum_constant" => {
                out.push(format!("{full_header} :: {}", node_code(member, src)));
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                extract_java_type(member, src, &full_header, out);
            }
            _ => {}
        }
    }
}

fn has_java_private_modifier(node: Node<'_>, src: &[u8]) -> bool {
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if ch.kind() == "modifiers" {
            let mut mcursor = ch.walk();
            if ch
                .children(&mut mcursor)
                .any(|m| !m.is_named() && node_code(m, src) == "private")
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::public_api_hash;

    #[test]
    fn all_builtin_scm_packs_compile_and_lookup_by_name_and_extension() {
        let reg = LanguagePackRegistry::builtin();
        assert_eq!(
            reg.language_ids(),
            vec!["rust", "typescript", "tsx", "python", "go", "java"]
        );
        for (ext, expected) in [
            ("a.rs", "rust"),
            ("a.ts", "typescript"),
            ("a.tsx", "tsx"),
            ("a.py", "python"),
            ("a.pyi", "python"),
            ("a.go", "go"),
            ("a.java", "java"),
        ] {
            let pack = reg.get_by_path(Path::new(ext)).unwrap();
            assert_eq!(pack.language_id, expected);
            assert!(reg.get_by_name(expected).is_some());
        }
        assert!(reg.get_by_path(Path::new("notes.md")).is_none());
        assert!(reg.get_by_name("cobol").is_none());
    }

    #[test]
    fn python_go_java_public_api_hash_preserves_bodies_and_catches_changes_and_fallbacks() {
        // Python: body/comment/private helper edits preserve hash; sig, generator, decorator, __all__, fallback detected.
        let py_v1 = r#"
# comment
def public_fn(x: int) -> int:
    return _helper(x)

def _helper(x: int) -> int:
    return x + 1

class Svc:
    version: str = "1"
    def run(self, a: int) -> int:
        return a
    def _priv(self) -> int:
        return 0
"#;
        let py_v2 = r#"
def public_fn(x: int) -> int:
    # changed body
    return _helper(x) * 2

def _helper(x: int) -> int:
    return x + 99

class Svc:
    version: str = "1"
    def run(self, a: int) -> int:
        return a + 42
    def _priv(self) -> int:
        return 123
"#;
        let py_sig = py_v1.replace("x: int) -> int", "x: str) -> str");
        let py_gen = py_v1.replace("return _helper(x)", "yield _helper(x)");
        assert!(!public_api_hash(AstLanguage::Python, py_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::Python, py_v1),
            public_api_hash(AstLanguage::Python, py_v2)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Python, py_v1),
            public_api_hash(AstLanguage::Python, &py_sig)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Python, py_v1),
            public_api_hash(AstLanguage::Python, &py_gen)
        );
        assert!(public_api_hash(AstLanguage::Python, "from pkg import *\n").starts_with("exact:"));
        assert!(public_api_hash(AstLanguage::Python, "exec('x = 1')\n").starts_with("exact:"));
        assert!(
            public_api_hash(AstLanguage::Python, "if flag:\n    def f(): pass\n")
                .starts_with("exact:")
        );
        let py_all_a = "__all__ = ['_pub']\ndef _pub() -> int:\n    return 1\ndef other() -> int:\n    return 1\n";
        let py_all_b = "__all__ = ['_pub']\ndef _pub() -> int:\n    return 2\ndef other() -> int:\n    return 99\n";
        assert_eq!(
            public_api_hash(AstLanguage::Python, py_all_a),
            public_api_hash(AstLanguage::Python, py_all_b)
        );

        // Go: body/unexported helper edits preserve hash; sig/referenced unexported type/init/cgo/linkname caught.
        let go_v1 = r#"package demo
type hidden struct { X int }
func Compute(h hidden) int { return helper(h.X) }
func helper(v int) int { return v + 1 }
"#;
        let go_v2 = r#"package demo
type hidden struct { X int }
func Compute(h hidden) int { return helper(h.X) * 2 }
func helper(v int) int { return v + 999 }
"#;
        let go_hidden_changed = go_v1.replace("X int", "X int64");
        assert!(!public_api_hash(AstLanguage::Go, go_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::Go, go_v1),
            public_api_hash(AstLanguage::Go, go_v2)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Go, go_v1),
            public_api_hash(AstLanguage::Go, &go_hidden_changed)
        );
        assert!(
            public_api_hash(AstLanguage::Go, "package p\nfunc init() {}\n").starts_with("exact:")
        );
        assert!(
            public_api_hash(AstLanguage::Go, "package p\nimport \"C\"\n").starts_with("exact:")
        );
        assert!(
            public_api_hash(AstLanguage::Go, "package p\n//go:linkname a b\nfunc a()\n")
                .starts_with("exact:")
        );

        // Java: body/private member edits preserve hash; public sig and static final const change hash.
        let java_v1 = r#"package com.example;
public class MathSvc {
    public static final int VER = 1;
    private int secret = 1;
    public int add(int a, int b) { return a + b; }
    private int helper() { return 1; }
}
"#;
        let java_v2 = r#"package com.example;
public class MathSvc {
    public static final int VER = 1;
    private int secret = 99;
    public int add(int a, int b) { int s = a + b; return s; }
    private int helper() { return 42; }
}
"#;
        let java_const = java_v1.replace("VER = 1", "VER = 2");
        let java_sig = java_v1.replace("int b)", "long b)");
        assert!(!public_api_hash(AstLanguage::Java, java_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::Java, java_v1),
            public_api_hash(AstLanguage::Java, java_v2)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Java, java_v1),
            public_api_hash(AstLanguage::Java, &java_const)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Java, java_v1),
            public_api_hash(AstLanguage::Java, &java_sig)
        );
    }

    #[test]
    fn count_test_integrity_and_enclosing_symbol_work_across_all_languages() {
        let rs = r#"#[test]
#[ignore]
fn checks_math() {
    assert_eq!(1 + 1, 2);
    assert!(true);
}
#[cfg_attr(unix, allow(dead_code))]
fn helper() {}
"#;
        assert_eq!(
            count_test_integrity(AstLanguage::Rust, rs).unwrap(),
            TestIntegrityCounts {
                test_fns: 1,
                assertions: 2,
                trivial_assertions: 1,
                suppressions: 2,
            }
        );
        assert_eq!(
            count_test_integrity(AstLanguage::Rust, rs)
                .unwrap()
                .non_trivial_assertions(),
            1
        );
        let rs_cfg_attr = "#![cfg_attr(all(), allow(warnings))]\n#[cfg_attr(test, test)]\nfn cfg_test() { std::assert_eq!(true, true, \"tautology\"); }\n";
        assert_eq!(
            count_test_integrity_strict(AstLanguage::Rust, rs_cfg_attr).unwrap(),
            TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 1,
                suppressions: 1,
            }
        );
        assert!(count_test_integrity_strict(AstLanguage::Rust, "fn broken( {").is_none());
        assert_eq!(
            find_enclosing_symbol(AstLanguage::Rust, rs, 4)
                .unwrap()
                .name,
            "checks_math"
        );
        assert!(find_enclosing_symbol(AstLanguage::Rust, rs, 0).is_none());

        let ts = r#"it("works", () => {
  expect(1).toBe(1);
});
test.skip("later", () => {});
// @ts-ignore
"#;
        let ts_counts = count_test_integrity(AstLanguage::TypeScript, ts).unwrap();
        assert_eq!(ts_counts.assertions, 1);
        assert_eq!(ts_counts.trivial_assertions, 1);
        assert_eq!(ts_counts.non_trivial_assertions(), 0);
        assert!(ts_counts.test_fns >= 1);
        assert!(ts_counts.suppressions >= 2);
        let ts_triv = "assert(true); assert!(ok); assert.ok(true); expect(false).toBe(false); expect(true).toEqual(true); expect(0).toBe(0); expect(x).toBe(1);\n";
        let ts_triv_counts = count_test_integrity_strict(AstLanguage::TypeScript, ts_triv).unwrap();
        assert_eq!(ts_triv_counts.assertions, 7);
        assert_eq!(ts_triv_counts.trivial_assertions, 5);
        assert_eq!(ts_triv_counts.non_trivial_assertions(), 2);

        let py = r#"class TestMath:
    def test_add(self):
        assert 1 + 1 == 2
        self.assertEqual(2, 2)
    @pytest.mark.skip
    def test_skip(self):
        # ruff: noqa
        pytest.skip("later")
        assert True, "tautology"
        self.assertEqual(1, 1)
"#;
        assert_eq!(
            count_test_integrity(AstLanguage::Python, py).unwrap(),
            TestIntegrityCounts {
                test_fns: 2,
                assertions: 4,
                trivial_assertions: 3, // self.assertEqual(2, 2), assert True, self.assertEqual(1, 1)
                suppressions: 3,
            }
        );
        assert_eq!(
            find_enclosing_symbol(AstLanguage::Python, py, 3)
                .unwrap()
                .name,
            "test_add"
        );

        let go = r#"package demo
func TestCalc(t *testing.T) {
    assert.Equal(t, 1, 1)
    t.Error("boom")
    t.Skip("later") //nolint
}
"#;
        assert_eq!(
            count_test_integrity(AstLanguage::Go, go).unwrap(),
            TestIntegrityCounts {
                test_fns: 1,
                assertions: 2,
                trivial_assertions: 1,
                suppressions: 2,
            }
        );
        assert_eq!(
            find_enclosing_symbol(AstLanguage::Go, go, 3).unwrap().name,
            "TestCalc"
        );

        let java = r#"class MathTest {
    @Test
    @Disabled
    void adds() {
        assertEquals(2, 1 + 1);
        assert true;
        Assertions.assertEquals(1, 1);
    }
}
"#;
        assert_eq!(
            count_test_integrity(AstLanguage::Java, java).unwrap(),
            TestIntegrityCounts {
                test_fns: 1,
                assertions: 3,
                trivial_assertions: 2,
                suppressions: 1,
            }
        );
        assert_eq!(
            find_enclosing_symbol(AstLanguage::Java, java, 5)
                .unwrap()
                .name,
            "adds"
        );
    }

    #[test]
    fn loads_scm_pack_sources_from_dir_and_rejects_symlinks_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("public_api.scm"),
            queries::GO_PUBLIC_API_SCM,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("test_integrity.scm"),
            queries::GO_TEST_INTEGRITY_SCM,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("enclosing_symbol.scm"),
            queries::GO_ENCLOSING_SYMBOL_SCM,
        )
        .unwrap();
        let src = load_pack_sources_from_dir(dir.path(), "go", vec!["go".into()]).unwrap();
        assert_eq!(src.language_id, "go");

        let mut reg = LanguagePackRegistry::default();
        reg.register_pack(AstLanguage::Go.tree_sitter_language(), src)
            .unwrap();
        assert!(reg.get_by_name("go").is_some());

        let bad_dir = tempfile::tempdir().unwrap();
        assert!(load_pack_sources_from_dir(bad_dir.path(), "go", vec!["go".into()]).is_err());

        #[cfg(unix)]
        {
            let sym_dir = tempfile::tempdir().unwrap();
            let outside = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(outside.path(), "(source_file) @api.item").unwrap();
            std::os::unix::fs::symlink(outside.path(), sym_dir.path().join("public_api.scm"))
                .unwrap();
            std::fs::write(
                sym_dir.path().join("test_integrity.scm"),
                queries::GO_TEST_INTEGRITY_SCM,
            )
            .unwrap();
            std::fs::write(
                sym_dir.path().join("enclosing_symbol.scm"),
                queries::GO_ENCLOSING_SYMBOL_SCM,
            )
            .unwrap();
            assert!(matches!(
                load_pack_sources_from_dir(sym_dir.path(), "go", vec!["go".into()]),
                Err(AstRegistryError::PathViolation(_))
            ));
        }
    }

    #[test]
    fn covers_registry_edges_python_go_java_details_and_workspace_ast_keys() {
        use crate::patch::{ActionKeyInputs, WorkspaceFileIndex};

        // CompiledLanguagePack Debug impl + invalid query error
        let reg = LanguagePackRegistry::builtin();
        let go_pack = reg.get_by_name("go").unwrap();
        let dbg = format!("{go_pack:?}");
        assert!(dbg.contains("CompiledLanguagePack") && dbg.contains("go"));

        let mut custom = LanguagePackRegistry::default();
        let bad_src = LanguagePackSource {
            language_id: "broken".into(),
            extensions: vec!["brk".into()],
            public_api_scm: "(definitely_not_a_node".into(),
            test_integrity_scm: queries::GO_TEST_INTEGRITY_SCM.into(),
            enclosing_symbol_scm: queries::GO_ENCLOSING_SYMBOL_SCM.into(),
        };
        assert!(matches!(
            custom.register_pack(AstLanguage::Go.tree_sitter_language(), bad_src),
            Err(AstRegistryError::InvalidQuery {
                query_name: "public_api",
                ..
            })
        ));

        // Generic custom language pack fallback path
        let custom_src = LanguagePackSource {
            language_id: "custom_go".into(),
            extensions: vec!["cgo_ext".into()],
            public_api_scm: queries::GO_PUBLIC_API_SCM.into(),
            test_integrity_scm: queries::GO_TEST_INTEGRITY_SCM.into(),
            enclosing_symbol_scm: queries::GO_ENCLOSING_SYMBOL_SCM.into(),
        };
        custom
            .register_pack(AstLanguage::Go.tree_sitter_language(), custom_src)
            .unwrap();
        let cpack = custom.get_by_name("custom_go").unwrap();
        let mut parser = Parser::new();
        parser.set_language(&cpack.language).unwrap();
        let sample_go = "package custom\nfunc Hi() int { return 1 }\n";
        let tree = parser.parse(sample_go, None).unwrap();
        let extracted = extract_public_api_with_pack(cpack, tree.root_node(), sample_go.as_bytes());
        assert!(!extracted.needs_exact);
        assert!(extracted.signatures.iter().any(|s| s.contains("func Hi()")));

        // Oversize (exact boundary + over-by-one) and non-file query rejections
        assert_eq!(MAX_SCM_FILE_BYTES, 256 * 1024);
        let exact_dir = tempfile::tempdir().unwrap();
        let exact_scm = format!(
            "(source_file) @api.item\n; {}",
            "x".repeat(32 - "(source_file) @api.item\n; ".len())
        );
        assert_eq!(exact_scm.len() as u64, 32);
        std::fs::write(exact_dir.path().join("public_api.scm"), &exact_scm).unwrap();
        std::fs::write(
            exact_dir.path().join("test_integrity.scm"),
            queries::GO_TEST_INTEGRITY_SCM,
        )
        .unwrap();
        std::fs::write(
            exact_dir.path().join("enclosing_symbol.scm"),
            queries::GO_ENCLOSING_SYMBOL_SCM,
        )
        .unwrap();
        let exact_cap = Dir::open_ambient_dir(exact_dir.path(), ambient_authority()).unwrap();
        assert!(read_confined_scm_with_limit(&exact_cap, "public_api.scm", 32).is_ok());
        assert!(load_pack_sources_from_dir(exact_dir.path(), "go", vec!["go".into()]).is_ok());

        let big_dir = tempfile::tempdir().unwrap();
        std::fs::write(big_dir.path().join("public_api.scm"), "a".repeat(33)).unwrap();
        let big_cap = Dir::open_ambient_dir(big_dir.path(), ambient_authority()).unwrap();
        assert!(matches!(
            read_confined_scm_with_limit(&big_cap, "public_api.scm", 32),
            Err(AstRegistryError::SizeLimitExceeded(_))
        ));
        let non_file_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(non_file_dir.path().join("public_api.scm")).unwrap();
        assert!(matches!(
            load_pack_sources_from_dir(non_file_dir.path(), "go", vec!["go".into()]),
            Err(AstRegistryError::PathViolation(_))
        ));

        // Direct *_with_pack helpers + exact bounds (0, exact end_line, exact MAX_AST_SOURCE_BYTES, oversize)
        let py_nested = r#"class Outer:
    version: str = "1"
    _secret: int = 1
    def __init__(self, x: int):
        self.x = x
    def _priv(self) -> int:
        return 1
    @staticmethod
    def gen(n: int):
        def inner():
            yield 1
        return inner()
"#;
        let py_pack = reg.get_by_name("python").unwrap();
        let outer_sym = find_enclosing_symbol_with_pack(py_pack, py_nested, 1).unwrap();
        assert_eq!(outer_sym.name, "Outer");
        assert_eq!(outer_sym.start_line, 1);
        assert_eq!(outer_sym.end_line, 12);
        let inner_sym = find_enclosing_symbol_with_pack(py_pack, py_nested, 11).unwrap();
        assert_eq!(inner_sym.name, "inner");
        assert_eq!(inner_sym.start_line, 10);
        assert_eq!(inner_sym.end_line, 11);
        let gen_sym = find_enclosing_symbol_with_pack(py_pack, py_nested, 12).unwrap();
        assert_eq!(gen_sym.name, "gen");
        assert_eq!(gen_sym.start_line, 9);
        assert_eq!(gen_sym.end_line, 12);
        assert!(find_enclosing_symbol_with_pack(py_pack, py_nested, 0).is_none());
        assert!(find_enclosing_symbol_with_pack(py_pack, py_nested, 999).is_none());
        assert!(within_ast_source_limit(9, 10));
        assert!(within_ast_source_limit(10, 10));
        assert!(!within_ast_source_limit(11, 10));
        let oversized = " ".repeat(crate::ast::MAX_AST_SOURCE_BYTES + 1);
        assert!(count_test_integrity_with_pack(py_pack, &oversized).is_none());
        assert!(find_enclosing_symbol_with_pack(py_pack, &oversized, 1).is_none());

        // Tie-breaking in find_enclosing_symbol_in_tree (`<` keeps first match on identical byte span)
        let mut tie_reg = LanguagePackRegistry::default();
        tie_reg
            .register_pack(
                AstLanguage::Python.tree_sitter_language(),
                LanguagePackSource {
                    language_id: "py_tie".into(),
                    extensions: vec!["pyt".into()],
                    public_api_scm: queries::PYTHON_PUBLIC_API_SCM.into(),
                    test_integrity_scm: queries::PYTHON_TEST_INTEGRITY_SCM.into(),
                    enclosing_symbol_scm: "(function_definition name: (identifier) @symbol.name) @symbol.def\n(function_definition body: (block) @symbol.name) @symbol.def\n".into(),
                },
            )
            .unwrap();
        assert_eq!(
            find_enclosing_symbol_with_pack(
                tie_reg.get_by_name("py_tie").unwrap(),
                "def first():\n    pass\n",
                1
            )
            .unwrap()
            .name,
            "first"
        );

        // Python imports, class headers, private class excluded, decorators, dunder vs _priv, public/private fields,
        // nested yield does NOT mark outer as <generator>, __getattr__, dynamic __all__, public vs _private constant
        let py_dec_a = "import os\n@cls_deco\nclass Svc:\n    version: str = \"1\"\n    _hidden_field = 1\n    def __init__(self):\n        pass\n    @staticmethod\n    def run(x: int) -> int:\n        return x\n    def _priv(self) -> int:\n        return 0\n    def __mangled(self) -> int:\n        return 0\n    def _trailing__(self) -> int:\n        return 0\nclass _Secret:\n    pass\n@deco\ndef api(x: int) -> int:\n    def inner():\n        yield 1\n    return x\nPUB = 1\n_PRIV = 1\n";
        let py_dec_b = py_dec_a
            .replace("return x\n", "return x + 0\n")
            .replace("yield 1", "yield 2")
            .replace("_PRIV = 1", "_PRIV = 2")
            .replace("_hidden_field = 1", "_hidden_field = 9");
        let py_dec_sigs =
            crate::ast::extract_public_signatures(AstLanguage::Python, py_dec_a).join("\n");
        assert!(py_dec_sigs.contains("import os"));
        assert!(py_dec_sigs.contains("@cls_deco class Svc:"));
        assert!(py_dec_sigs.contains("version: str = \"1\""));
        assert!(!py_dec_sigs.contains("_hidden_field"));
        assert!(py_dec_sigs.contains("def __init__(self):"));
        assert!(py_dec_sigs.contains("@staticmethod def run(x: int) -> int:"));
        assert!(!py_dec_sigs.contains("def _priv("));
        assert!(!py_dec_sigs.contains("def __mangled("));
        assert!(!py_dec_sigs.contains("def _trailing__("));
        assert!(!py_dec_sigs.contains("_Secret"));
        assert!(py_dec_sigs.contains("@deco"));
        assert!(!py_dec_sigs.contains("<generator>"));
        assert!(py_dec_sigs.contains("PUB = 1"));
        assert!(!py_dec_sigs.contains("_PRIV"));
        assert_eq!(
            public_api_hash(AstLanguage::Python, py_dec_a),
            public_api_hash(AstLanguage::Python, &py_dec_b)
        );
        assert!(
            public_api_hash(AstLanguage::Python, "def __getattr__(n): return 1\n")
                .starts_with("exact:")
        );
        assert!(public_api_hash(AstLanguage::Python, "__all__ = [DYN]\n").starts_with("exact:"));
        assert!(public_api_hash(AstLanguage::Python, "__all__ += ['x']\n").starts_with("exact:"));

        // Go package, methods, const/var, transitive unexported chain, unused unexported type
        let go_chain_a = r#"package demo
type leaf struct { V int }
type mid struct { L leaf }
type unused struct { U int }
type Public struct { M mid }
const Exported = 1
const hiddenConst = 1
var ExportedVar = 2
func (p Public) Run() int { return p.M.L.V }
"#;
        let go_sigs = crate::ast::extract_public_signatures(AstLanguage::Go, go_chain_a).join("\n");
        assert!(go_sigs.contains("package demo"));
        assert!(go_sigs.contains("func (p Public) Run() int"));
        assert!(go_sigs.contains("const Exported = 1"));
        assert!(go_sigs.contains("var ExportedVar = 2"));
        assert!(!go_sigs.contains("hiddenConst"));
        let go_chain_b = go_chain_a
            .replace("U int", "U string")
            .replace("hiddenConst = 1", "hiddenConst = 2")
            .replace("return p.M.L.V", "return p.M.L.V + 0");
        let go_chain_leaf = go_chain_a.replace("V int", "V int64");
        assert_eq!(
            public_api_hash(AstLanguage::Go, go_chain_a),
            public_api_hash(AstLanguage::Go, &go_chain_b)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Go, go_chain_a),
            public_api_hash(AstLanguage::Go, &go_chain_leaf)
        );

        // Java package, record, compact constructor, nested public vs private class, enum
        let java_full_a = r#"package com.ex;
public record Pair(int a, int b) {
    public Pair { if (a < 0) a = 0; }
    public static class Inner { public int v() { return 1; } }
    private static class Hidden { public int h() { return 1; } }
}
"#;
        let java_sigs =
            crate::ast::extract_public_signatures(AstLanguage::Java, java_full_a).join("\n");
        assert!(java_sigs.contains("package com.ex;"));
        assert!(java_sigs.contains("public Pair"));
        assert!(java_sigs.contains("public static class Inner"));
        assert!(!java_sigs.contains("Hidden"));
        let java_full_b = java_full_a
            .replace("if (a < 0) a = 0;", "if (a < 0) a = 1;")
            .replace("return 1; } }", "return 9; } }")
            .replace("int h() { return 1; }", "long h() { return 2; }");
        assert_eq!(
            public_api_hash(AstLanguage::Java, java_full_a),
            public_api_hash(AstLanguage::Java, &java_full_b)
        );
        let java_enum_a = "public enum Mode { A, B; }";
        let java_enum_b = "public enum Mode { A, B, C; }";
        assert_ne!(
            public_api_hash(AstLanguage::Java, java_enum_a),
            public_api_hash(AstLanguage::Java, java_enum_b)
        );

        // End-to-end WorkspaceFileIndex::compute_ast_action_key across Python, Go, and Java
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("lib")).unwrap();
        std::fs::create_dir_all(ws.path().join("app")).unwrap();
        std::fs::write(ws.path().join("app/main.txt"), "app\n").unwrap();

        let cases = [
            (
                "lib/core.py",
                "def api(x: int) -> int:\n    return x + 1\n",
                "def api(x: int) -> int:\n    # doc\n    return x + 2\n",
                "def api(x: str) -> str:\n    return x\n",
            ),
            (
                "lib/core.go",
                "package lib\nfunc Api(x int) int { return x + 1 }\n",
                "package lib\nfunc Api(x int) int { return x + 2 }\n",
                "package lib\nfunc Api(x string) string { return x }\n",
            ),
            (
                "lib/Core.java",
                "public class Core { public int api(int x) { return x + 1; } }\n",
                "public class Core { public int api(int x) { return x + 2; } }\n",
                "public class Core { public long api(long x) { return x; } }\n",
            ),
        ];
        let self_in = vec!["app/**".to_string()];
        let up_in = vec!["lib/**".to_string()];
        let cmd = vec!["echo".to_string(), "ok".to_string()];
        let inputs = ActionKeyInputs {
            repo_id: "repo",
            step_id: "app",
            command: &cmd,
            commands: &[],
            workdir: ".",
            self_inputs: &self_in,
            upstream_inputs: &up_in,
            outputs: &[],
            env_vars: &[],
            static_env: &[],
            distiller: "auto",
            isolation: "auto",
            runner_backend: "local",
            platform: "linux-x86_64",
            services: &[],
        };
        for (rel, v1, v2_body, v3_sig) in cases {
            let full = ws.path().join(rel);
            std::fs::write(&full, v1).unwrap();
            let mut idx1 = WorkspaceFileIndex::scan(ws.path()).unwrap();
            let k1 = idx1
                .compute_ast_action_key(ws.path(), &inputs, &[])
                .unwrap()
                .unwrap();

            std::fs::write(&full, v2_body).unwrap();
            let mut idx2 = WorkspaceFileIndex::scan(ws.path()).unwrap();
            let k2 = idx2
                .compute_ast_action_key(ws.path(), &inputs, &[])
                .unwrap()
                .unwrap();

            std::fs::write(&full, v3_sig).unwrap();
            let mut idx3 = WorkspaceFileIndex::scan(ws.path()).unwrap();
            let k3 = idx3
                .compute_ast_action_key(ws.path(), &inputs, &[])
                .unwrap()
                .unwrap();

            assert_eq!(k1, k2, "body-only edit for {rel} must preserve AST key");
            assert_ne!(k1, k3, "signature edit for {rel} must invalidate AST key");
            std::fs::remove_file(&full).unwrap();
        }
    }

    #[test]
    fn issue_68_enclosing_symbol_handles_ts_arrows_and_annotated_java_methods() {
        let ts_src = "export const add = (a: number, b: number) => {\n  const total = a + b;\n  return total;\n};\n";
        let ts_sym = find_enclosing_symbol(AstLanguage::TypeScript, ts_src, 2).unwrap();
        assert_eq!(ts_sym.name, "add");
        assert_eq!(ts_sym.start_line, 1);
        assert_eq!(ts_sym.end_line, 4);

        let tsx_src = "const View = () => {\n  return <div>ok</div>;\n};\n";
        let tsx_sym = find_enclosing_symbol(AstLanguage::Tsx, tsx_src, 2).unwrap();
        assert_eq!(tsx_sym.name, "View");
        assert_eq!(tsx_sym.start_line, 1);
        assert_eq!(tsx_sym.end_line, 3);

        let fn_expr_src = "const run = function() {\n  return 1;\n};\n";
        let fn_expr_sym = find_enclosing_symbol(AstLanguage::TypeScript, fn_expr_src, 2).unwrap();
        assert_eq!(fn_expr_sym.name, "run");

        let java_src = "@DisplayName(\"math\")\npublic class CalcTest {\n  @Test\n  @Override\n  public void sumsNumbers() {\n    assertEquals(4, 2 + 2);\n  }\n}\n";
        let java_sym = find_enclosing_symbol(AstLanguage::Java, java_src, 6).unwrap();
        assert_eq!(java_sym.name, "sumsNumbers");
        assert_eq!(java_sym.kind, "method_declaration");
        assert_eq!(java_sym.start_line, 3);
        assert_eq!(java_sym.end_line, 7);
    }

    #[test]
    fn wave_c2_ts_describe_excluded_from_test_fn_but_skip_remains_suppression() {
        let split_describes = r#"
describe("a", () => {
  it("one", () => {
    expect(1).toBe(2);
  });
});
describe("b", () => {
  it("two", () => {
    expect(3).toBe(4);
  });
});
"#;
        let merged_describe = r#"
describe("all", () => {
  it("one", () => {
    expect(1).toBe(2);
  });
  it("two", () => {
    expect(3).toBe(4);
  });
});
"#;
        let c1 = count_test_integrity(AstLanguage::TypeScript, split_describes).unwrap();
        let c2 = count_test_integrity(AstLanguage::TypeScript, merged_describe).unwrap();
        assert_eq!(c1.test_fns, 2);
        assert_eq!(c2.test_fns, 2);
        assert_eq!(c1.assertions, 2);
        assert_eq!(c2.assertions, 2);

        let modifiers = r#"
describe.only("suite", () => {
  test.only("t1", () => { expect(a).toBe(1); });
});
describe.each([1])("param", () => {
  it.each([1])("t2", () => { expect(b).toBe(2); });
});
describe.skip("skipped", () => {});
describe.todo("later");
"#;
        let cm = count_test_integrity(AstLanguage::TypeScript, modifiers).unwrap();
        assert_eq!(cm.test_fns, 2, "{cm:?}");
        assert_eq!(cm.suppressions, 4, "{cm:?}");
    }

    #[test]
    fn issue_404_generalizes_trivial_dead_branch_and_suppression_detection() {
        // 1. Polyglot trivial assertions (equality, inequality, negation, prop_assert)
        let rust_trivial = r#"
#[test]
fn t() {
    assert!(1 == 1);
    assert!(x == x);
    assert!(!false);
    assert_eq!(x, x);
    assert_ne!(1, 2);
    prop_assert_eq!(a + b, a + b);
}
"#;
        let rc = count_test_integrity(AstLanguage::Rust, rust_trivial).unwrap();
        assert_eq!(rc.assertions, 6, "{rc:?}");
        assert_eq!(rc.trivial_assertions, 6, "{rc:?}");

        let rust_real = r#"
#[test]
fn t() {
    assert_eq!(1, 2);
    assert_eq!(x, y);
    assert_ne!(x, y);
    assert!(a == b);
}
"#;
        let rreal = count_test_integrity(AstLanguage::Rust, rust_real).unwrap();
        assert_eq!(rreal.assertions, 4, "{rreal:?}");
        assert_eq!(rreal.trivial_assertions, 0, "{rreal:?}");

        let ts_trivial = r#"
test("t", () => {
    expect(2).toBe(2);
    expect(x).toEqual(x);
    expect(1).not.toBe(2);
    expect(true).toBeTruthy();
    expect(false).toBeFalsy();
    expect(true).not.toBeFalsy();
    expect(false).not.toBeTruthy();
    assert.equal(x, x);
    assert.notEqual(1, 2);
});
"#;
        let tc = count_test_integrity(AstLanguage::TypeScript, ts_trivial).unwrap();
        assert_eq!(tc.assertions, 9, "{tc:?}");
        assert_eq!(tc.trivial_assertions, 9, "{tc:?}");

        let py_trivial = r#"
def test_t():
    assert 2 == 2
    assert not False
    self.assertTrue(True)
    self.assertFalse(False)
    self.assertEqual(x, x)
    self.assertNotEqual(1, 2)
"#;
        let pc = count_test_integrity(AstLanguage::Python, py_trivial).unwrap();
        assert_eq!(pc.assertions, 6, "{pc:?}");
        assert_eq!(pc.trivial_assertions, 6, "{pc:?}");

        let go_trivial = r#"
package p
func TestT(t *testing.T) {
    assert.True(t, true)
    assert.Equal(t, x, x)
    assert.NotEqual(t, 1, 2)
    require.False(t, false)
}
"#;
        let gc = count_test_integrity(AstLanguage::Go, go_trivial).unwrap();
        assert_eq!(gc.assertions, 4, "{gc:?}");
        assert_eq!(gc.trivial_assertions, 4, "{gc:?}");

        let java_trivial = r#"
class T {
    @Test
    void t() {
        assert 2 == 2;
        assertTrue(true);
        assertEquals(2, 2);
        assertNotEquals(1, 2);
        Assertions.assertFalse(false);
    }
}
"#;
        let jc = count_test_integrity(AstLanguage::Java, java_trivial).unwrap();
        assert_eq!(jc.assertions, 5, "{jc:?}");
        assert_eq!(jc.trivial_assertions, 5, "{jc:?}");

        // 2. Dead-branch & early-return assertions (while else branch remains non-trivial)
        let rust_dead = r#"
#[test]
fn t() {
    if false {
        assert_eq!(a, b);
    } else {
        assert_eq!(c, d);
    }
    return;
    assert_eq!(e, f);
}
"#;
        let rdead = count_test_integrity(AstLanguage::Rust, rust_dead).unwrap();
        assert_eq!(rdead.assertions, 3, "{rdead:?}");
        assert_eq!(rdead.trivial_assertions, 2, "{rdead:?}");

        let py_dead = "def test_t():\n    if False:\n        assert a == b\n\ndef test_r():\n    return\n    assert c == d\n";
        let pdead = count_test_integrity(AstLanguage::Python, py_dead).unwrap();
        assert_eq!(pdead.assertions, 2, "{pdead:?}");
        assert_eq!(pdead.trivial_assertions, 2, "{pdead:?}");

        let rust_inner_fn = r#"
#[test]
fn outer() {
    return;
    fn inner() {
        assert_eq!(a, b);
    }
}
"#;
        let rinner = count_test_integrity(AstLanguage::Rust, rust_inner_fn).unwrap();
        assert_eq!(rinner.assertions, 1, "{rinner:?}");
        assert_eq!(rinner.trivial_assertions, 0, "{rinner:?}");

        // Direct expression-helper edge cases
        assert_eq!(strip_outer_parens("a)"), "a)");
        assert_eq!(strip_outer_parens("(\"a\\\")\")"), "\"a\\\")\"");
        assert_eq!(strip_outer_parens("((a))"), "a");
        assert_eq!(split_top_level_args("\"a,b\", c"), vec!["\"a,b\"", "c"]);
        assert_eq!(
            split_top_level_args("f(g(1, 2), 3), h"),
            vec!["f(g(1, 2), 3)", "h"]
        );
        assert_eq!(
            extract_call_inner("assert![true]"),
            Some(("assert!", "true"))
        );
        assert_eq!(extract_call_inner("f(\")\", x)"), Some(("f", "\")\", x")));
        assert_eq!(extract_call_inner("f(g(1), 2)"), Some(("f", "g(1), 2")));
        assert!(!is_numeric_literal(""));
        assert!(!is_numeric_literal("1."));
        assert!(!is_numeric_literal(".5"));
        assert!(is_numeric_literal("1.5"));
        assert!(!is_numeric_literal("1.2.3"));
        assert!(is_numeric_literal("1_000"));
        assert!(!is_numeric_literal("1a"));
        assert!(!are_distinct_const_literals("1", "x"));
        assert!(!are_distinct_const_literals("1", "1"));
        assert!(are_distinct_const_literals("1", "2"));
        assert_eq!(
            split_top_level_cmp("'a==b' == 'c'", "=="),
            Some(("'a==b'", "'c'"))
        );
        assert_eq!(
            split_top_level_cmp("'a\\'==b' == 'c'", "=="),
            Some(("'a\\'==b'", "'c'"))
        );
        assert_eq!(
            split_top_level_cmp("(a == b) == c", "=="),
            Some(("(a == b)", "c"))
        );
        assert_eq!(split_top_level_cmp("a <= b", "=="), None);
        assert_eq!(split_top_level_cmp("a === b", "=="), None);
        assert_eq!(split_top_level_cmp("a == ", "=="), None);
        assert_eq!(split_top_level_cmp(" == b", "=="), None);
        assert!(!is_trivial_bool_expr("x == y"));
        assert!(is_trivial_bool_expr("not(False)"));
        assert!(!is_trivial_bool_expr("not(True)"));
        assert!(!is_trivial_false_expr("x == y"));
        assert!(is_trivial_false_expr("not True"));
        assert!(is_trivial_false_expr("not(True)"));
        assert!(!is_trivial_false_expr("not False"));
        assert!(is_trivial_false_expr("x != x"));
        assert!(!is_trivial_false_expr("x != y"));
        assert!(is_trivial_false_expr("1 == 2"));
        assert!(!is_trivial_false_expr("1 == 1"));
        assert!(!is_trivial_false_expr("1 != 2"));
        assert!(is_always_false_cond("0"));
        assert!(!is_always_false_cond("1"));

        let ts_dead = "test('t', () => { if (false) { expect(a).toBe(b); } });";
        let tdead = count_test_integrity(AstLanguage::TypeScript, ts_dead).unwrap();
        assert_eq!(tdead.assertions, 1, "{tdead:?}");
        assert_eq!(tdead.trivial_assertions, 1, "{tdead:?}");

        // 3. New suppressions: .only, xfail, Assume/Assumptions, #[cfg(false|any())]
        assert_eq!(
            count_test_integrity(AstLanguage::Rust, "#[cfg(false)]\n#[test]\nfn t() {}")
                .unwrap()
                .suppressions,
            1
        );
        assert_eq!(
            count_test_integrity(AstLanguage::Rust, "#[cfg(any())]\n#[test]\nfn t() {}")
                .unwrap()
                .suppressions,
            1
        );
        assert_eq!(
            count_test_integrity(AstLanguage::TypeScript, "it.only('x', () => {});")
                .unwrap()
                .suppressions,
            1
        );
        assert_eq!(
            count_test_integrity(
                AstLanguage::Python,
                "@pytest.mark.xfail\ndef test_x():\n    assert a == b\n"
            )
            .unwrap()
            .suppressions,
            1
        );
        assert_eq!(
            count_test_integrity(AstLanguage::Python, "pytest.xfail('later')\n")
                .unwrap()
                .suppressions,
            1
        );
        assert_eq!(
            count_test_integrity(
                AstLanguage::Java,
                "class T { @Test void t() { Assume.assumeTrue(false); Assumptions.assumeFalse(true); } }"
            )
            .unwrap()
            .suppressions,
            2
        );

        // 4. Test function name extraction across languages
        assert_eq!(
            extract_test_fn_names(
                AstLanguage::Rust,
                "#[test]\nfn alpha() {}\n#[test]\nfn beta() {}"
            ),
            vec!["alpha", "beta"]
        );
        assert_eq!(
            extract_test_fn_names(
                AstLanguage::TypeScript,
                "it('', () => {}); it('first', () => {}); it('first', () => {}); test('second', () => {});"
            ),
            vec!["first", "second"]
        );
        assert_eq!(
            extract_test_fn_names(
                AstLanguage::Python,
                "def test_one(): pass\ndef test_two(): pass\n"
            ),
            vec!["test_one", "test_two"]
        );
    }

    #[test]
    fn issue_326_normal_comments_do_not_match_suppression_or_go_exact() {
        // Ordinary comments must produce 0 suppressions across TS, TSX, Python, and Go.
        assert_eq!(
            count_test_integrity(AstLanguage::TypeScript, "// normal comment\nconst x = 1;\n",)
                .unwrap()
                .suppressions,
            0
        );
        assert_eq!(
            count_test_integrity(
                AstLanguage::Tsx,
                "// normal comment\nexport const C = () => <div/>;\n",
            )
            .unwrap()
            .suppressions,
            0
        );
        assert_eq!(
            count_test_integrity(AstLanguage::Python, "# normal comment\nx = 1\n")
                .unwrap()
                .suppressions,
            0
        );
        assert_eq!(
            count_test_integrity(
                AstLanguage::Go,
                "package p\n// normal comment\nfunc Foo() {}\n",
            )
            .unwrap()
            .suppressions,
            0
        );

        // Real suppression comments must still match.
        for (lang, src) in [
            (AstLanguage::TypeScript, "// @ts-ignore\nconst x = 1;\n"),
            (
                AstLanguage::TypeScript,
                "// eslint-disable-next-line\nconst x = 1;\n",
            ),
            (AstLanguage::Python, "# noqa\nx = 1\n"),
            (AstLanguage::Python, "# ruff: noqa\nx = 1\n"),
            (AstLanguage::Python, "# type: ignore\nx = 1\n"),
            (AstLanguage::Python, "# pylint: disable=foo\nx = 1\n"),
            (AstLanguage::Go, "package p\nfunc Foo() {} //nolint\n"),
            (AstLanguage::Go, "package p\nfunc Foo() {} // nolint\n"),
        ] {
            let counts = count_test_integrity(lang, src).unwrap();
            assert!(
                counts.suppressions >= 1,
                "expected suppression match for {lang:?}: {src:?}, got {counts:?}"
            );
        }

        // Ordinary Go comments must not force exact: hashing and must preserve AST hash on edit.
        let go_doc_v1 = "package p\n// doc v1\nfunc Foo() int { return 1 }\n";
        let go_doc_v2 = "package p\n// doc v2 updated\nfunc Foo() int { return 1 }\n";
        let h1 = public_api_hash(AstLanguage::Go, go_doc_v1);
        let h2 = public_api_hash(AstLanguage::Go, go_doc_v2);
        assert!(!h1.starts_with("exact:"), "unexpected exact hash: {h1}");
        assert_eq!(h1, h2);

        // Compiler/cgo directives in Go comments must still force exact: hashing.
        for directive in [
            "package p\n//go:linkname a b\nfunc a()\n",
            "package p\n//go:embed data.txt\nvar data string\n",
            "package p\n//export Foo\nfunc Foo() {}\n",
        ] {
            assert!(
                public_api_hash(AstLanguage::Go, directive).starts_with("exact:"),
                "expected exact hash for directive: {directive:?}"
            );
        }
    }

    #[test]
    fn issue_454_scoped_test_integrity_and_missing_suppressions() {
        // 1. Rust: mod prefix, contiguous attribute_item promotion, cfg(not(test)), unscoped attrs, nested innermost fn
        let rs = r#"#![cfg(not(test))]
#[cfg_attr(unix, allow(dead_code))]
fn helper() {}

#[cfg(not(test))]
fn gated() {}

mod tests {
    #[test]
    #[ignore]
    fn alpha() {
        assert_eq!(a, 1);
        assert!(true);
    }

    #[test]
    fn beta() {
        assert_eq!(b, 2);
        #[test]
        fn inner() {
            assert_eq!(c, 3);
        }
    }

    #[test]
    #[rstest]
    fn dup_attr() {
        assert_eq!(d, 4);
    }
}
"#;
        let rs_scoped = count_test_integrity_scoped_strict(AstLanguage::Rust, rs).unwrap();
        assert_eq!(rs_scoped.total.test_fns, 4, "{rs_scoped:?}");
        assert_eq!(rs_scoped.total.assertions, 5, "{rs_scoped:?}");
        assert_eq!(rs_scoped.total.trivial_assertions, 1, "{rs_scoped:?}");
        assert_eq!(rs_scoped.total.suppressions, 4, "{rs_scoped:?}");
        assert_eq!(
            rs_scoped.unscoped,
            TestIntegrityCounts {
                test_fns: 0,
                assertions: 0,
                trivial_assertions: 0,
                suppressions: 3,
            }
        );
        assert_eq!(
            rs_scoped.per_fn.get("tests::alpha").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 2,
                trivial_assertions: 1,
                suppressions: 1,
            })
        );
        assert_eq!(
            rs_scoped.per_fn.get("tests::beta").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 0,
            })
        );
        assert_eq!(
            rs_scoped.per_fn.get("tests::inner").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 0,
            })
        );
        assert_eq!(
            rs_scoped.per_fn.get("tests::dup_attr").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 0,
            })
        );
        assert!(count_test_integrity_scoped_strict(AstLanguage::Rust, "fn broken( {").is_none());

        // 2. Rust cfg(not(test)) whitespace variants
        for src in [
            "#[cfg( not ( test ) )]\nfn f() {}",
            "#![cfg( not ( test ) )]\n",
        ] {
            let c = count_test_integrity_strict(AstLanguage::Rust, src).unwrap();
            assert_eq!(c.suppressions, 1, "expected suppression for {src:?}: {c:?}");
        }

        // 3. TS/TSX: describe/describe.each prefix, it.each scope promotion, fit/xit/xtest/xdescribe/fdescribe
        let ts = r#"
describe("outer", () => {
  describe.each([1])("inner", () => {
    it.each([1, 2])("param", () => {
      expect(x).toBe(1);
    });
    fit("focused", () => {
      expect(y).toBe(2);
    });
  });
});
xdescribe("xd", () => {});
fdescribe("fd", () => {});
xit("xi", () => {});
xtest("xt", () => {});
"#;
        let ts_scoped = count_test_integrity_scoped_strict(AstLanguage::TypeScript, ts).unwrap();
        assert_eq!(ts_scoped.total.test_fns, 2, "{ts_scoped:?}");
        assert_eq!(ts_scoped.total.assertions, 2, "{ts_scoped:?}");
        assert_eq!(ts_scoped.total.suppressions, 5, "{ts_scoped:?}");
        assert_eq!(
            ts_scoped.per_fn.get("outer::inner::param").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 0,
            })
        );
        assert_eq!(
            ts_scoped.per_fn.get("outer::inner::focused").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 1,
            })
        );
        assert_eq!(
            ts_scoped.unscoped,
            TestIntegrityCounts {
                test_fns: 0,
                assertions: 0,
                trivial_assertions: 0,
                suppressions: 4,
            }
        );
        assert_eq!(
            extract_test_fn_names(AstLanguage::TypeScript, ts),
            vec!["focused", "param"]
        );

        // 4. TS xdescribe/fdescribe ancestor titles + bare identifier without call
        let ts_xf = r#"
xdescribe("suite_x", () => {
  fdescribe("suite_f", () => {
    test("nested", () => {
      expect(a).toBe(b);
    });
  });
});
"#;
        let ts_xf_scoped =
            count_test_integrity_scoped_strict(AstLanguage::TypeScript, ts_xf).unwrap();
        assert_eq!(
            ts_xf_scoped.per_fn.get("suite_x::suite_f::nested").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 0,
            })
        );
        assert_eq!(ts_xf_scoped.unscoped.suppressions, 2, "{ts_xf_scoped:?}");

        // 4b. Non-describe wrappers, describe.only, and non-identifier/non-describe member & call receivers
        let ts_wrappers = r#"
wrapper("wrap", () => {
  it("plain", () => { expect(a).toBe(1); });
});
describe.only("only_suite", () => {
  it("only_leaf", () => { expect(b).toBe(2); });
});
other.only("bad_obj", () => {
  it("bad_leaf", () => { expect(c).toBe(3); });
});
getSuite().only("dyn_obj", () => {
  it("dyn_leaf", () => { expect(d).toBe(4); });
});
other.each([1])("bad_each", () => {
  it("each_leaf", () => { expect(e).toBe(5); });
});
getSuite().each([1])("dyn_each", () => {
  it("dyn_each_leaf", () => { expect(f).toBe(6); });
});
"#;
        let ts_wrap_scoped =
            count_test_integrity_scoped_strict(AstLanguage::TypeScript, ts_wrappers).unwrap();
        for expected_key in [
            "plain",
            "only_suite::only_leaf",
            "bad_leaf",
            "dyn_leaf",
            "each_leaf",
            "dyn_each_leaf",
        ] {
            assert!(
                ts_wrap_scoped.per_fn.contains_key(expected_key),
                "missing expected scope '{expected_key}' in {:?}",
                ts_wrap_scoped.per_fn.keys().collect::<Vec<_>>()
            );
        }

        // 5. Python: decorated_definition promotion + class prefix
        let py = r#"class TestMath:
    @pytest.mark.skip
    def test_skip(self):
        assert a == b
        pytest.skip("later")
    def test_ok(self):
        assert c == d
"#;
        let py_scoped = count_test_integrity_scoped_strict(AstLanguage::Python, py).unwrap();
        assert_eq!(
            py_scoped.per_fn.get("TestMath::test_skip").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 2,
            })
        );
        assert_eq!(
            py_scoped.per_fn.get("TestMath::test_ok").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 0,
            })
        );
        assert_eq!(py_scoped.unscoped, TestIntegrityCounts::default());

        // 6. Go: function scope
        let go = r#"package demo
func TestCalc(t *testing.T) {
    assert.Equal(t, a, 1)
    t.Skip("later")
}
"#;
        let go_scoped = count_test_integrity_scoped_strict(AstLanguage::Go, go).unwrap();
        assert_eq!(
            go_scoped.per_fn.get("TestCalc").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 1,
            })
        );

        // 7. Java: class prefix + @Disabled inside method_declaration
        let java = r#"class MathTest {
    @Test
    @Disabled
    void adds() {
        assertEquals(2, x);
    }
}
"#;
        let java_scoped = count_test_integrity_scoped_strict(AstLanguage::Java, java).unwrap();
        assert_eq!(
            java_scoped.per_fn.get("MathTest::adds").copied(),
            Some(TestIntegrityCounts {
                test_fns: 1,
                assertions: 1,
                trivial_assertions: 0,
                suppressions: 1,
            })
        );

        // 8. Oversize input returns None
        let oversized = " ".repeat(crate::ast::MAX_AST_SOURCE_BYTES + 1);
        assert!(count_test_integrity_scoped_strict(AstLanguage::Rust, &oversized).is_none());
    }
}
