// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::cargo::{parse_cargo_json, parse_cargo_test_text, parse_rustc_text};
use super::generic::parse_generic;
use super::go::parse_go_text;
use super::jest::parse_jest_vitest_text;
use super::junit::{parse_junit_xml, parse_maven_gradle_javac_text};
use super::pytest::parse_pytest_text;
use super::sarif::{parse_sarif_json_in_workspace, parse_sarif_json_in_workspace_limited};
use super::snippet::enrich_diagnostics_with_snippets;
use super::tsc::parse_tsc_text;
use std::path::Path;
use std::sync::LazyLock;
use sumex_core::DistillerKind;

/// Borrowed inputs handed to every [`DiagnosticParser`] implementation.
#[derive(Debug, Clone, Copy)]
pub struct ParserInput<'a> {
    pub stdout: &'a str,
    pub stderr: &'a str,
    pub combined: &'a str,
    pub workspace_root: Option<&'a Path>,
}

/// Structured output returned by a [`DiagnosticParser`].
#[derive(Debug, Clone, Default)]
pub struct ParseOutcome {
    pub diagnostics: Vec<DistilledDiagnostic>,
    /// When `true`, an empty `diagnostics` vector represents a valid zero-finding payload
    /// (such as clean SARIF 2.1.0 or clean JUnit XML) and suppresses the generic tail fallback.
    pub suppress_tail_fallback: bool,
}

/// Pluggable parser turning raw step stdout/stderr into structured diagnostics.
pub trait DiagnosticParser: Send + Sync {
    /// Canonical lowercase parser identifier (matches [`DistillerKind::as_str`] for built-ins).
    fn id(&self) -> &'static str;

    /// Returns `true` when `name` matches an alternate identifier for this parser.
    fn matches_alias(&self, _name: &str) -> bool {
        false
    }

    /// Lower values are probed earlier during `"auto"` detection.
    fn auto_priority(&self) -> u16 {
        100
    }

    /// Parses raw stdout/stderr into structured diagnostics.
    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome;

    /// Parses raw stdout/stderr when the caller will keep at most `max_diagnostics` entries,
    /// allowing expensive snippet/AST enrichment to stop after the top ranked findings.
    fn parse_with_limit(&self, input: &ParserInput<'_>, _max_diagnostics: usize) -> ParseOutcome {
        self.parse(input)
    }

    /// Returns `true` when `outcome` is confident enough to stop `"auto"` probing immediately.
    fn is_confident_auto_match(&self, outcome: &ParseOutcome) -> bool {
        outcome.suppress_tail_fallback || !outcome.diagnostics.is_empty()
    }
}

/// Ordered registry of [`DiagnosticParser`] implementations supporting explicit lookup and auto-detection.
pub struct DiagnosticParserRegistry {
    parsers: Vec<Box<dyn DiagnosticParser>>,
}

impl Default for DiagnosticParserRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl DiagnosticParserRegistry {
    /// Returns the shared process-wide registry pre-loaded with all built-in parsers.
    pub fn builtin() -> &'static Self {
        static BUILTIN: LazyLock<DiagnosticParserRegistry> =
            LazyLock::new(DiagnosticParserRegistry::with_builtins);
        &BUILTIN
    }

    /// Constructs a mutable registry pre-loaded with all built-in parsers.
    pub fn with_builtins() -> Self {
        let mut reg = Self {
            parsers: Vec::new(),
        };
        reg.register(Box::new(SarifParser));
        reg.register(Box::new(JunitParser));
        reg.register(Box::new(CargoParser));
        reg.register(Box::new(TscParser));
        reg.register(Box::new(JestParser));
        reg.register(Box::new(PytestParser));
        reg.register(Box::new(GoParser));
        reg.register(Box::new(GenericParser));
        reg
    }

    /// Registers a parser, replacing any existing parser with the same canonical `id()`.
    pub fn register(&mut self, parser: Box<dyn DiagnosticParser>) {
        let id = parser.id();
        self.parsers.retain(|p| !p.id().eq_ignore_ascii_case(id));
        self.parsers.push(parser);
        self.parsers
            .sort_by_key(|p| (p.auto_priority(), p.id().to_ascii_lowercase()));
    }

    /// Looks up a registered parser by canonical ID or alias (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&dyn DiagnosticParser> {
        self.parsers
            .iter()
            .find(|p| p.id().eq_ignore_ascii_case(name) || p.matches_alias(name))
            .map(|p| p.as_ref())
    }

    /// Lists canonical IDs of all registered parsers in auto-detection priority order.
    pub fn parser_ids(&self) -> Vec<&'static str> {
        self.parsers.iter().map(|p| p.id()).collect()
    }

    /// Probes registered parsers in priority order, returning the first confident match
    /// (or the first non-empty lower-confidence fallback when no confident parser matches).
    pub fn parse_auto(&self, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_auto_with_limit(input, usize::MAX)
    }

    /// Limit-aware variant of [`Self::parse_auto`].
    pub fn parse_auto_with_limit(
        &self,
        input: &ParserInput<'_>,
        max_diagnostics: usize,
    ) -> ParseOutcome {
        let mut low_confidence: Option<ParseOutcome> = None;
        for parser in &self.parsers {
            let outcome = parser.parse_with_limit(input, max_diagnostics);
            if parser.is_confident_auto_match(&outcome) {
                return outcome;
            }
            if low_confidence.is_none() && !outcome.diagnostics.is_empty() {
                low_confidence = Some(outcome);
            }
        }
        low_confidence.unwrap_or_default()
    }

    /// Dispatches parsing for a typed [`DistillerKind`].
    pub fn parse_for_kind(&self, kind: &DistillerKind, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_for_kind_with_limit(kind, input, usize::MAX)
    }

    /// Limit-aware variant of [`Self::parse_for_kind`].
    pub fn parse_for_kind_with_limit(
        &self,
        kind: &DistillerKind,
        input: &ParserInput<'_>,
        max_diagnostics: usize,
    ) -> ParseOutcome {
        if *kind == DistillerKind::Auto {
            return self.parse_auto_with_limit(input, max_diagnostics);
        }
        self.parse_by_name_with_limit(kind.as_str(), input, max_diagnostics)
    }

    /// Dispatches parsing by parser name, alias, or `"auto"`.
    pub fn parse_by_name(&self, name: &str, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_by_name_with_limit(name, input, usize::MAX)
    }

    /// Limit-aware variant of [`Self::parse_by_name`].
    pub fn parse_by_name_with_limit(
        &self,
        name: &str,
        input: &ParserInput<'_>,
        max_diagnostics: usize,
    ) -> ParseOutcome {
        if name.eq_ignore_ascii_case("auto") {
            return self.parse_auto_with_limit(input, max_diagnostics);
        }
        self.get(name)
            .map(|p| p.parse_with_limit(input, max_diagnostics))
            .unwrap_or_default()
    }
}

struct SarifParser;

impl DiagnosticParser for SarifParser {
    fn id(&self) -> &'static str {
        "sarif"
    }

    fn auto_priority(&self) -> u16 {
        10
    }

    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
        if let Some(diagnostics) = parse_sarif_json_in_workspace(input.stdout, input.workspace_root)
            .or_else(|| parse_sarif_json_in_workspace(input.stderr, input.workspace_root))
            .or_else(|| parse_sarif_json_in_workspace(input.combined, input.workspace_root))
        {
            ParseOutcome {
                diagnostics,
                suppress_tail_fallback: true,
            }
        } else {
            ParseOutcome::default()
        }
    }

    fn parse_with_limit(&self, input: &ParserInput<'_>, max_diagnostics: usize) -> ParseOutcome {
        let limit = (max_diagnostics != usize::MAX).then_some(max_diagnostics);
        if let Some(diagnostics) =
            parse_sarif_json_in_workspace_limited(input.stdout, input.workspace_root, limit)
                .or_else(|| {
                    parse_sarif_json_in_workspace_limited(input.stderr, input.workspace_root, limit)
                })
                .or_else(|| {
                    parse_sarif_json_in_workspace_limited(
                        input.combined,
                        input.workspace_root,
                        limit,
                    )
                })
        {
            ParseOutcome {
                diagnostics,
                suppress_tail_fallback: true,
            }
        } else {
            ParseOutcome::default()
        }
    }
}

struct JunitParser;

impl DiagnosticParser for JunitParser {
    fn id(&self) -> &'static str {
        "junit"
    }

    fn matches_alias(&self, name: &str) -> bool {
        ["maven", "gradle", "javac"]
            .iter()
            .any(|a| a.eq_ignore_ascii_case(name))
    }

    fn auto_priority(&self) -> u16 {
        20
    }

    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_with_limit(input, usize::MAX)
    }

    fn parse_with_limit(&self, input: &ParserInput<'_>, max_diagnostics: usize) -> ParseOutcome {
        let mut outcome = if let Some(diagnostics) =
            parse_junit_xml(input.stdout, input.workspace_root)
        {
            if !diagnostics.is_empty() {
                ParseOutcome {
                    diagnostics,
                    suppress_tail_fallback: true,
                }
            } else if !input.stderr.trim().is_empty() {
                if let Some(stderr_xml) = parse_junit_xml(input.stderr, input.workspace_root)
                    && !stderr_xml.is_empty()
                {
                    ParseOutcome {
                        diagnostics: stderr_xml,
                        suppress_tail_fallback: true,
                    }
                } else {
                    ParseOutcome {
                        diagnostics: parse_maven_gradle_javac_text(
                            input.stderr,
                            input.workspace_root,
                        ),
                        suppress_tail_fallback: false,
                    }
                }
            } else {
                ParseOutcome {
                    diagnostics: vec![],
                    suppress_tail_fallback: true,
                }
            }
        } else if let Some(diagnostics) = parse_junit_xml(input.stderr, input.workspace_root) {
            if !diagnostics.is_empty() || input.stdout.trim().is_empty() {
                ParseOutcome {
                    diagnostics,
                    suppress_tail_fallback: true,
                }
            } else {
                ParseOutcome {
                    diagnostics: parse_maven_gradle_javac_text(input.stdout, input.workspace_root),
                    suppress_tail_fallback: false,
                }
            }
        } else {
            ParseOutcome {
                diagnostics: parse_maven_gradle_javac_text(input.combined, input.workspace_root),
                suppress_tail_fallback: false,
            }
        };
        enrich_diagnostics_with_snippets(
            &mut outcome.diagnostics,
            input.workspace_root,
            max_diagnostics,
        );
        outcome
    }

    fn is_confident_auto_match(&self, outcome: &ParseOutcome) -> bool {
        !outcome.diagnostics.is_empty()
    }
}

struct CargoParser;

impl DiagnosticParser for CargoParser {
    fn id(&self) -> &'static str {
        "cargo"
    }

    fn auto_priority(&self) -> u16 {
        30
    }

    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_with_limit(input, usize::MAX)
    }

    fn parse_with_limit(&self, input: &ParserInput<'_>, max_diagnostics: usize) -> ParseOutcome {
        let mut diagnostics = parse_cargo_json(input.stdout, input.workspace_root);
        let test_diags = parse_cargo_test_text(input.combined, input.workspace_root);
        diagnostics.extend(test_diags);
        if diagnostics.is_empty() {
            diagnostics = parse_rustc_text(input.combined, input.workspace_root);
        }
        for (idx, d) in diagnostics.iter_mut().enumerate() {
            d.id = format!("diag_{}", idx + 1);
        }
        enrich_diagnostics_with_snippets(&mut diagnostics, input.workspace_root, max_diagnostics);
        ParseOutcome {
            diagnostics,
            suppress_tail_fallback: false,
        }
    }

    fn is_confident_auto_match(&self, outcome: &ParseOutcome) -> bool {
        outcome
            .diagnostics
            .iter()
            .any(|d| d.code.is_some() || d.file.is_some())
    }
}

struct TscParser;

impl DiagnosticParser for TscParser {
    fn id(&self) -> &'static str {
        "tsc"
    }

    fn auto_priority(&self) -> u16 {
        40
    }

    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_with_limit(input, usize::MAX)
    }

    fn parse_with_limit(&self, input: &ParserInput<'_>, max_diagnostics: usize) -> ParseOutcome {
        let mut diagnostics = parse_tsc_text(input.combined, input.workspace_root);
        enrich_diagnostics_with_snippets(&mut diagnostics, input.workspace_root, max_diagnostics);
        ParseOutcome {
            diagnostics,
            suppress_tail_fallback: false,
        }
    }
}

struct JestParser;

impl DiagnosticParser for JestParser {
    fn id(&self) -> &'static str {
        "jest"
    }

    fn matches_alias(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("vitest")
    }

    fn auto_priority(&self) -> u16 {
        50
    }

    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_with_limit(input, usize::MAX)
    }

    fn parse_with_limit(&self, input: &ParserInput<'_>, max_diagnostics: usize) -> ParseOutcome {
        let mut diagnostics = parse_jest_vitest_text(input.combined, input.workspace_root);
        enrich_diagnostics_with_snippets(&mut diagnostics, input.workspace_root, max_diagnostics);
        ParseOutcome {
            diagnostics,
            suppress_tail_fallback: false,
        }
    }
}

struct PytestParser;

impl DiagnosticParser for PytestParser {
    fn id(&self) -> &'static str {
        "pytest"
    }

    fn auto_priority(&self) -> u16 {
        60
    }

    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_with_limit(input, usize::MAX)
    }

    fn parse_with_limit(&self, input: &ParserInput<'_>, max_diagnostics: usize) -> ParseOutcome {
        let mut diagnostics = parse_pytest_text(input.combined, input.workspace_root);
        enrich_diagnostics_with_snippets(&mut diagnostics, input.workspace_root, max_diagnostics);
        ParseOutcome {
            diagnostics,
            suppress_tail_fallback: false,
        }
    }
}

struct GoParser;

impl DiagnosticParser for GoParser {
    fn id(&self) -> &'static str {
        "go"
    }

    fn auto_priority(&self) -> u16 {
        70
    }

    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_with_limit(input, usize::MAX)
    }

    fn parse_with_limit(&self, input: &ParserInput<'_>, max_diagnostics: usize) -> ParseOutcome {
        let mut diagnostics = parse_go_text(input.combined, input.workspace_root);
        enrich_diagnostics_with_snippets(&mut diagnostics, input.workspace_root, max_diagnostics);
        ParseOutcome {
            diagnostics,
            suppress_tail_fallback: false,
        }
    }
}

struct GenericParser;

impl DiagnosticParser for GenericParser {
    fn id(&self) -> &'static str {
        "generic"
    }

    fn auto_priority(&self) -> u16 {
        90
    }

    fn parse(&self, input: &ParserInput<'_>) -> ParseOutcome {
        self.parse_with_limit(input, usize::MAX)
    }

    fn parse_with_limit(&self, input: &ParserInput<'_>, max_diagnostics: usize) -> ParseOutcome {
        let mut diagnostics = parse_generic(input.combined, input.workspace_root);
        enrich_diagnostics_with_snippets(&mut diagnostics, input.workspace_root, max_diagnostics);
        ParseOutcome {
            diagnostics,
            suppress_tail_fallback: false,
        }
    }
}
