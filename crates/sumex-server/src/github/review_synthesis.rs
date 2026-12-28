// SPDX-License-Identifier: Apache-2.0

//! Asynchronous human review synthesis renderers for GitHub Check Runs and sticky PR comments:
//! Semantic AST Diff, `eval_verdicts`, and aggregated AppSec / Uirapia SARIF + SSVC summaries.

use super::checks::truncate;
use super::sticky_comment::{escape_table_cell, sanitize_code_cell};
use crate::engine::RunResult;
use sumex_core::SemanticDiffSummary;
use sumex_distill::{DistilledDiagnostic, DistilledDiagnostics, EvalVerdict};

pub(super) const MAX_APPSEC_ROWS: usize = 15;
pub(super) const MAX_SEMANTIC_SIGS_PER_FILE: usize = 12;

/// Aggregated counts for `category == "security" || category == "sarif"` diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct AppSecSarifSummary {
    pub(super) total: usize,
    pub(super) errors: usize,
    pub(super) warnings: usize,
    pub(super) notices: usize,
    pub(super) kev_count: usize,
    pub(super) ssvc_act: usize,
    pub(super) ssvc_attend: usize,
    pub(super) ssvc_track_star: usize,
    pub(super) ssvc_track: usize,
}

pub(super) fn extract_ssvc_from_hint(hint: Option<&str>) -> Option<&'static str> {
    let raw = hint?;
    let upper = raw.to_ascii_uppercase();
    let idx = upper.find("SSVC:")?;
    let after = upper.get(idx + 5..)?.trim_start();
    let token_end = after
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '*' || c == '_' || c == '-'))
        .unwrap_or(after.len());
    let token = after.get(..token_end)?;
    match token {
        "ACT" => Some("ACT"),
        "ATTEND" => Some("ATTEND"),
        "TRACK*" | "TRACK_STAR" => Some("TRACK*"),
        "TRACK" => Some("TRACK"),
        _ => None,
    }
}

fn hint_has_kev(hint: Option<&str>) -> bool {
    hint.is_some_and(|h| h.to_ascii_uppercase().contains("KEV:"))
}

fn ssvc_urgency_rank(ssvc: Option<&str>) -> u8 {
    match ssvc {
        Some("ACT") => 0,
        Some("ATTEND") => 1,
        Some("TRACK*") => 2,
        Some("TRACK") => 3,
        _ => 4,
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "error" => 0,
        "warning" => 1,
        _ => 2,
    }
}

struct AppSecRow<'a> {
    workdir: &'a str,
    diag: &'a DistilledDiagnostic,
    ssvc: Option<&'static str>,
}

fn collect_appsec_sarif(
    diagnostics: &[DistilledDiagnostics],
) -> (AppSecSarifSummary, Vec<AppSecRow<'_>>) {
    let mut summary = AppSecSarifSummary::default();
    let mut rows = Vec::new();
    for report in diagnostics {
        for diag in &report.diagnostics {
            if !matches!(diag.category.as_str(), "security" | "sarif") {
                continue;
            }
            summary.total = summary.total.saturating_add(1);
            match diag.severity.to_ascii_lowercase().as_str() {
                "error" => summary.errors = summary.errors.saturating_add(1),
                "warning" => summary.warnings = summary.warnings.saturating_add(1),
                _ => summary.notices = summary.notices.saturating_add(1),
            }
            if hint_has_kev(diag.hint.as_deref()) {
                summary.kev_count = summary.kev_count.saturating_add(1);
            }
            let ssvc = extract_ssvc_from_hint(diag.hint.as_deref());
            match ssvc {
                Some("ACT") => summary.ssvc_act = summary.ssvc_act.saturating_add(1),
                Some("ATTEND") => summary.ssvc_attend = summary.ssvc_attend.saturating_add(1),
                Some("TRACK*") => {
                    summary.ssvc_track_star = summary.ssvc_track_star.saturating_add(1);
                }
                Some("TRACK") => summary.ssvc_track = summary.ssvc_track.saturating_add(1),
                _ => {}
            }
            rows.push(AppSecRow {
                workdir: report.workdir.as_deref().unwrap_or(""),
                diag,
                ssvc,
            });
        }
    }
    rows.sort_by(|a, b| {
        ssvc_urgency_rank(a.ssvc)
            .cmp(&ssvc_urgency_rank(b.ssvc))
            .then_with(|| severity_rank(&a.diag.severity).cmp(&severity_rank(&b.diag.severity)))
            .then_with(|| a.diag.file.cmp(&b.diag.file))
            .then_with(|| a.diag.line.cmp(&b.diag.line))
            .then_with(|| a.diag.code.cmp(&b.diag.code))
    });
    (summary, rows)
}

fn format_ssvc_badges(s: &AppSecSarifSummary) -> String {
    let mut parts = Vec::new();
    if s.ssvc_act > 0 {
        parts.push(format!("`ACT`: {}", s.ssvc_act));
    }
    if s.ssvc_attend > 0 {
        parts.push(format!("`ATTEND`: {}", s.ssvc_attend));
    }
    if s.ssvc_track_star > 0 {
        parts.push(format!("`TRACK*`: {}", s.ssvc_track_star));
    }
    if s.ssvc_track > 0 {
        parts.push(format!("`TRACK`: {}", s.ssvc_track));
    }
    if s.kev_count > 0 {
        parts.push(format!("`KEV`: {}", s.kev_count));
    }
    parts.join(" · ")
}

/// Renders aggregated AppSec / Uirapia SARIF + SSVC diagnostics as redacted Markdown.
pub(super) fn render_appsec_sarif_markdown(
    diagnostics: &[DistilledDiagnostics],
    redact: impl Fn(&str) -> String,
) -> Option<String> {
    let (summary, rows) = collect_appsec_sarif(diagnostics);
    if summary.total == 0 {
        return None;
    }
    let mut md = String::new();
    md.push_str("#### 🛡️ AppSec & SARIF Summary\n\n");
    md.push_str(&format!(
        "- **Total:** `{}` (`{}` error, `{}` warning, `{}` notice)",
        summary.total, summary.errors, summary.warnings, summary.notices
    ));
    let badges = format_ssvc_badges(&summary);
    if !badges.is_empty() {
        md.push_str(&format!(" | **Priority:** {badges}"));
    }
    md.push_str("\n\n");
    md.push_str("| Severity | SSVC | Rule | Location | Message |\n");
    md.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for row in rows.iter().take(MAX_APPSEC_ROWS) {
        let workdir = row.workdir;
        let diag = row.diag;
        let ssvc = row.ssvc;
        let sev = sanitize_code_cell(&redact(&diag.severity));
        let ssvc_cell = ssvc.unwrap_or("-");
        let rule = sanitize_code_cell(&redact(diag.code.as_deref().unwrap_or("-")));
        let loc_raw = match (diag.file.as_deref(), diag.line) {
            (Some(f), Some(l)) if !workdir.is_empty() && !f.starts_with(&format!("{workdir}/")) => {
                format!("{workdir}/{f}:{l}")
            }
            (Some(f), Some(l)) => format!("{f}:{l}"),
            (Some(f), None) if !workdir.is_empty() && !f.starts_with(&format!("{workdir}/")) => {
                format!("{workdir}/{f}")
            }
            (Some(f), None) => f.to_string(),
            (None, _) => "-".to_string(),
        };
        let loc = sanitize_code_cell(&redact(&loc_raw));
        let msg = escape_table_cell(&truncate(&redact(&diag.message), 160));
        md.push_str(&format!(
            "| `{sev}` | `{ssvc_cell}` | `{rule}` | `{loc}` | {msg} |\n"
        ));
    }
    if rows.len() > MAX_APPSEC_ROWS {
        md.push_str(&format!(
            "\n_Showing top {MAX_APPSEC_ROWS} of {} security/SARIF findings._\n",
            rows.len()
        ));
    }
    md.push('\n');
    Some(md)
}

const MAX_EVAL_VERDICT_ROWS: usize = 20;

/// Renders LLM-as-a-Judge `eval_verdicts` as a redacted Markdown table.
pub(super) fn render_eval_verdicts_markdown(
    verdicts: &[EvalVerdict],
    redact: impl Fn(&str) -> String,
) -> Option<String> {
    if verdicts.is_empty() {
        return None;
    }
    let mut md = String::new();
    md.push_str("#### 🧪 LLM-as-a-Judge Evals\n\n");
    md.push_str("| Eval | Verdict | Score | Model | Reasoning |\n");
    md.push_str("| :--- | :---: | ---: | :--- | :--- |\n");
    let shown = verdicts.len().min(MAX_EVAL_VERDICT_ROWS);
    for v in verdicts.iter().take(shown) {
        let eval_id = sanitize_code_cell(&redact(&v.eval_id));
        let badge = if v.passed { "✅ PASS" } else { "❌ FAIL" };
        let model = sanitize_code_cell(&redact(&v.model));
        let reasoning = escape_table_cell(&truncate(&redact(&v.reasoning), 240));
        md.push_str(&format!(
            "| `{eval_id}` | {badge} | `{:.2}` | `{model}` | {reasoning} |\n",
            v.score
        ));
    }
    if verdicts.len() > shown {
        md.push_str(&format!(
            "\n_... {} additional eval verdict(s) omitted._\n",
            verdicts.len() - shown
        ));
    }
    md.push('\n');
    Some(md)
}

/// Formats a code signature for safe placement inside a single-backtick GFM inline code span,
/// preserving `->`, `=>`, and generic `<T>` while preventing span breakout or newlines.
fn sanitize_signature_cell(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' | '|' | '`' => ' ',
            _ => c,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Renders the Semantic AST Diff summary as redacted Markdown.
pub(super) fn render_semantic_ast_diff_markdown(
    summary: &SemanticDiffSummary,
    redact: impl Fn(&str) -> String,
) -> Option<String> {
    if summary.files.is_empty() && summary.truncated_files == 0 {
        return None;
    }
    let mut md = String::new();
    md.push_str("#### 🔍 Semantic AST Diff\n\n");
    md.push_str(&format!(
        "- **Public API:** `+{}` added · `~{}` modified · `-{}` removed/breaking · `{}` internal-only file(s)\n\n",
        summary.total_added,
        summary.total_modified,
        summary.total_removed,
        summary.internal_only_files
    ));
    let open_attr = if summary.total_removed > 0 || summary.total_modified > 0 {
        " open"
    } else {
        ""
    };
    md.push_str(&format!(
        "<details{open_attr}>\n<summary><strong>Public API changes by file</strong></summary>\n\n"
    ));
    for f in &summary.files {
        let path = sanitize_code_cell(&redact(&f.path));
        let lang = sanitize_code_cell(&f.language);
        if f.parse_fallback {
            md.push_str(&format!(
                "- `{path}` ({lang}) — _parse fallback (syntax error or oversized file)_\n"
            ));
            continue;
        }
        if f.internal_only {
            md.push_str(&format!(
                "- `{path}` ({lang}) — internal-only (no public API change)\n"
            ));
            continue;
        }
        md.push_str(&format!(
            "- `{path}` ({lang}) — `+{}` `~{}` `-{}`\n",
            f.added.len(),
            f.modified.len(),
            f.removed.len()
        ));
        let mut shown = 0usize;
        for sig in &f.removed {
            if shown >= MAX_SEMANTIC_SIGS_PER_FILE {
                break;
            }
            let clean = sanitize_signature_cell(&truncate(&redact(sig), 180));
            md.push_str(&format!("  - `-` `{clean}`\n"));
            shown += 1;
        }
        for m in &f.modified {
            if shown >= MAX_SEMANTIC_SIGS_PER_FILE {
                break;
            }
            let before = sanitize_signature_cell(&truncate(&redact(&m.before), 180));
            let after = sanitize_signature_cell(&truncate(&redact(&m.after), 180));
            md.push_str(&format!("  - `~` `{before}` → `{after}`\n"));
            shown += 1;
        }
        for sig in &f.added {
            if shown >= MAX_SEMANTIC_SIGS_PER_FILE {
                break;
            }
            let clean = sanitize_signature_cell(&truncate(&redact(sig), 180));
            md.push_str(&format!("  - `+` `{clean}`\n"));
            shown += 1;
        }
        let total_file_changes = f
            .removed
            .len()
            .saturating_add(f.modified.len())
            .saturating_add(f.added.len());
        if total_file_changes > shown {
            md.push_str(&format!(
                "  - _... {} more signature change(s) omitted_\n",
                total_file_changes - shown
            ));
        }
    }
    if summary.truncated_files > 0 {
        md.push_str(&format!(
            "\n_... {} additional source file(s) omitted._\n",
            summary.truncated_files
        ));
    }
    md.push_str("\n</details>\n\n");
    Some(md)
}

/// Renders compact synthesis lines appended to the `Sumex Policy` Check Run body.
pub(super) fn render_policy_review_addendum(
    res: &RunResult,
    semantic_diff: Option<&SemanticDiffSummary>,
) -> String {
    let mut out = String::new();
    if let Some(sd) = semantic_diff
        && (!sd.files.is_empty() || sd.truncated_files > 0)
    {
        out.push_str(&format!(
            "- **Semantic AST Diff:** `+{}` added, `~{}` modified, `-{}` removed/breaking, `{}` internal-only file(s)\n",
            sd.total_added, sd.total_modified, sd.total_removed, sd.internal_only_files
        ));
    }
    if !res.eval_verdicts.is_empty() {
        let passed = res.eval_verdicts.iter().filter(|v| v.passed).count();
        let total = res.eval_verdicts.len();
        out.push_str(&format!("- **Eval Verdicts:** `{passed}/{total}` passed\n"));
    }
    let (sarif, _) = collect_appsec_sarif(&res.diagnostics);
    if sarif.total > 0 {
        let badges = format_ssvc_badges(&sarif);
        if badges.is_empty() {
            out.push_str(&format!(
                "- **AppSec & SARIF:** `{}` finding(s) (`{}` error, `{}` warning, `{}` notice)\n",
                sarif.total, sarif.errors, sarif.warnings, sarif.notices
            ));
        } else {
            out.push_str(&format!(
                "- **AppSec & SARIF:** `{}` finding(s) ({badges})\n",
                sarif.total
            ));
        }
    }
    let advisory_ids: Vec<String> = res
        .steps
        .iter()
        .filter(|s| s.state == "ADVISORY_FAILED")
        .map(|s| format!("`{}`", sanitize_code_cell(&s.step_id)))
        .collect();
    if !advisory_ids.is_empty() {
        out.push_str(&format!(
            "- **Advisory Warnings:** `{}` non-blocking step(s) failed ({})\n",
            advisory_ids.len(),
            advisory_ids.join(", ")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumex_core::{FileSemanticDiff, ModifiedSignature};
    use sumex_distill::{CompressionStats, FlakinessReport};
    use sumex_policy::{PolicyDecision, PolicyEvaluation, RiskLevel, SecretVault};

    fn mk_diag(
        id: &str,
        category: &str,
        severity: &str,
        code: Option<&str>,
        loc: Option<(&str, Option<usize>)>,
        message: &str,
        hint: Option<&str>,
    ) -> DistilledDiagnostic {
        DistilledDiagnostic {
            id: id.into(),
            severity: severity.into(),
            category: category.into(),
            code: code.map(String::from),
            file: loc.map(|(f, _)| f.to_string()),
            line: loc.and_then(|(_, l)| l),
            column: None,
            end_line: None,
            symbol_signature: None,
            ast_context: None,
            message: message.into(),
            clean_stack_trace: vec![],
            hint: hint.map(String::from),
        }
    }

    fn mk_report(workdir: Option<&str>, diags: Vec<DistilledDiagnostic>) -> DistilledDiagnostics {
        DistilledDiagnostics {
            schema_version: "1.0".into(),
            run_id: "r1".into(),
            step_id: "scan".into(),
            flakiness: FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: CompressionStats {
                raw_bytes: 10,
                distilled_bytes: 10,
                compression_ratio: 0.0,
                estimated_tokens_saved: 0,
            },
            raw_log_cas_hash: "sha256:x".into(),
            diagnostics: diags,
            truncated_count: 0,
            workdir: workdir.map(String::from),
        }
    }

    #[test]
    fn renders_appsec_sarif_eval_and_semantic_diff_with_redaction_and_escaping() {
        let mut vault = SecretVault::new();
        let dyn_secret = format!("ghp_{}", "z".repeat(36));
        vault.insert("TEST_TOK", &dyn_secret);
        let redact = |s: &str| vault.redact_str(s);

        assert!(render_appsec_sarif_markdown(&[], redact).is_none());
        assert!(render_eval_verdicts_markdown(&[], redact).is_none());
        assert!(
            render_semantic_ast_diff_markdown(&SemanticDiffSummary::default(), redact).is_none()
        );

        assert_eq!(
            extract_ssvc_from_hint(Some("fix [SSVC: act | KEV: known exploited]")),
            Some("ACT")
        );
        assert_eq!(extract_ssvc_from_hint(Some("SSVC: attend")), Some("ATTEND"));
        assert_eq!(extract_ssvc_from_hint(Some("SSVC: track*")), Some("TRACK*"));
        assert_eq!(
            extract_ssvc_from_hint(Some("SSVC: TRACK_STAR")),
            Some("TRACK*")
        );
        assert_eq!(extract_ssvc_from_hint(Some("SSVC: TRACK-INVALID")), None);
        assert_eq!(extract_ssvc_from_hint(Some("SSVC: track")), Some("TRACK"));
        assert_eq!(extract_ssvc_from_hint(Some("SSVC: unknown")), None);
        assert_eq!(extract_ssvc_from_hint(None), None);

        let mut diags = vec![
            mk_diag(
                "d1",
                "compile",
                "error",
                Some("E1"),
                Some(("a.rs", Some(1))),
                "skip",
                None,
            ),
            mk_diag(
                "d-sev-note",
                "security",
                "note",
                Some("R-SEV-NOTE"),
                Some(("same.rs", Some(9))),
                "sev note",
                None,
            ),
            mk_diag(
                "d-sev-warn",
                "security",
                "warning",
                Some("R-SEV-WARN"),
                Some(("same.rs", Some(9))),
                "sev warn",
                None,
            ),
            mk_diag(
                "d-sev-err",
                "security",
                "error",
                Some("R-SEV-ERR"),
                Some(("same.rs", Some(9))),
                "sev err",
                None,
            ),
            mk_diag(
                "d2",
                "sarif",
                "note",
                Some("R-NOTE"),
                Some(("same.rs", Some(9))),
                "note msg",
                Some("SSVC: TRACK"),
            ),
            mk_diag(
                "d3",
                "security",
                "warning",
                Some("R-ATTEND"),
                Some(("same.rs", Some(9))),
                &format!("leaked {dyn_secret} | <b>tag</b>"),
                Some("SSVC: ATTEND"),
            ),
            mk_diag(
                "d4",
                "security",
                "error",
                Some("R-ACT"),
                Some(("a.rs", Some(2))),
                "critical finding",
                Some("SSVC: ACT | KEV: known exploited"),
            ),
            mk_diag(
                "d5",
                "security",
                "warning",
                Some("R-TS"),
                Some(("same.rs", Some(9))),
                "track star msg",
                Some("SSVC: TRACK*"),
            ),
        ];
        for i in 0..11 {
            diags.push(mk_diag(
                &format!("x{i}"),
                "security",
                "note",
                Some("R-EXTRA"),
                Some(("z_extra.rs", Some((i + 1) as usize))),
                "extra",
                None,
            ));
        }

        let reports = vec![mk_report(Some("pkg"), diags)];
        let appsec_md = render_appsec_sarif_markdown(&reports, redact).unwrap();
        assert!(appsec_md.contains("#### 🛡️ AppSec & SARIF Summary"));
        assert!(appsec_md.contains("- **Total:** `18` (`2` error, `3` warning, `13` notice)"));
        assert!(appsec_md.contains("`ACT`: 1"));
        assert!(appsec_md.contains("`ATTEND`: 1"));
        assert!(appsec_md.contains("`TRACK*`: 1"));
        assert!(appsec_md.contains("`TRACK`: 1"));
        assert!(appsec_md.contains("`KEV`: 1"));
        assert!(appsec_md.contains("pkg/a.rs:2"));
        assert!(appsec_md.contains("\\[REDACTED_BY_SUMEX\\]"));
        assert!(!appsec_md.contains(&dyn_secret));
        assert!(appsec_md.contains("\\| &lt;b&gt;tag&lt;/b&gt;"));
        assert!(appsec_md.contains("Showing top 15 of 18"));
        let pos = |rule: &str| appsec_md.find(rule).unwrap();
        assert!(pos("R-ACT") < pos("R-ATTEND"));
        assert!(pos("R-ATTEND") < pos("R-TS"));
        assert!(pos("R-TS") < pos("R-NOTE"));
        assert!(pos("R-NOTE") < pos("R-SEV-ERR"));
        assert!(pos("R-SEV-ERR") < pos("R-SEV-WARN"));
        assert!(pos("R-SEV-WARN") < pos("R-SEV-NOTE"));

        // Workdir prefix deduplication, None workdir/line, no SSVC/KEV, exact MAX_APPSEC_ROWS (15).
        let mut exact_15 = vec![
            mk_diag(
                "w1",
                "security",
                "error",
                Some("W1"),
                Some(("pkg/already.rs", Some(3))),
                "already prefixed line",
                None,
            ),
            mk_diag(
                "w2",
                "security",
                "warning",
                Some("W2"),
                Some(("pkg/already.rs", None)),
                "already prefixed no line",
                None,
            ),
            mk_diag(
                "w3",
                "security",
                "warning",
                Some("W3"),
                Some(("rel.rs", None)),
                "relative no line",
                None,
            ),
            mk_diag(
                "w4",
                "security",
                "note",
                Some("W4"),
                None,
                "no location",
                None,
            ),
        ];
        for i in 0..9 {
            exact_15.push(mk_diag(
                &format!("eq{i}"),
                "security",
                "warning",
                Some("WEQ"),
                Some(("eq.rs", Some(i + 1))),
                "eq",
                None,
            ));
        }
        let boundary_reports = vec![
            mk_report(Some("pkg"), exact_15),
            mk_report(
                None,
                vec![
                    mk_diag(
                        "nw1",
                        "security",
                        "error",
                        Some("NW1"),
                        Some(("root.rs", Some(4))),
                        "no workdir line",
                        None,
                    ),
                    mk_diag(
                        "nw2",
                        "security",
                        "warning",
                        Some("NW2"),
                        Some(("root.rs", None)),
                        "no workdir no line",
                        None,
                    ),
                ],
            ),
        ];
        let boundary_md = render_appsec_sarif_markdown(&boundary_reports, redact).unwrap();
        assert!(boundary_md.contains("| `pkg/already.rs:3` |"));
        assert!(!boundary_md.contains("pkg/pkg/"));
        assert!(boundary_md.contains("| `pkg/already.rs` |"));
        assert!(boundary_md.contains("| `pkg/rel.rs` |"));
        assert!(boundary_md.contains("| `root.rs:4` |"));
        assert!(boundary_md.contains("| `root.rs` |"));
        assert!(boundary_md.contains("| `-` |"));
        assert!(!boundary_md.contains("**Priority:**"));
        assert!(!boundary_md.contains("Showing top"));

        let verdicts = vec![
            EvalVerdict {
                eval_id: "rubric-a".into(),
                model: "gpt-judge".into(),
                passed: true,
                score: 0.95,
                reasoning: format!("ok {dyn_secret} | <script>"),
            },
            EvalVerdict {
                eval_id: "rubric-b".into(),
                model: "gpt-judge".into(),
                passed: false,
                score: 0.2,
                reasoning: "needs tests".into(),
            },
        ];
        let eval_md = render_eval_verdicts_markdown(&verdicts, redact).unwrap();
        assert!(eval_md.contains("#### 🧪 LLM-as-a-Judge Evals"));
        assert!(eval_md.contains("✅ PASS"));
        assert!(eval_md.contains("❌ FAIL"));
        assert!(eval_md.contains("`0.95`"));
        assert!(eval_md.contains("\\[REDACTED_BY_SUMEX\\]"));
        assert!(!eval_md.contains(&dyn_secret));
        assert!(eval_md.contains("\\| &lt;script&gt;"));

        let sanitized_sig = sanitize_signature_cell("fn f<T>(`x`|y)\n\r\t-> Res => Ok");
        assert_eq!(sanitized_sig, "fn f<T>( x y) -> Res => Ok");
        assert!(!sanitized_sig.contains('`'));
        assert!(!sanitized_sig.contains('|'));
        assert!(!sanitized_sig.contains('\n'));
        assert!(!sanitized_sig.contains('\r'));
        assert!(!sanitized_sig.contains('\t'));

        let sd = SemanticDiffSummary {
            files: vec![
                FileSemanticDiff {
                    path: "src/lib.rs".into(),
                    language: "rust".into(),
                    added: vec!["pub fn added()".into()],
                    removed: vec![format!("pub fn old_{dyn_secret}()")],
                    modified: vec![ModifiedSignature {
                        symbol_key: "fn:chg".into(),
                        before: "pub fn chg(a: u8)".into(),
                        after: "pub fn chg(a: u16)".into(),
                    }],
                    internal_only: false,
                    parse_fallback: false,
                },
                FileSemanticDiff {
                    path: "src/body.rs".into(),
                    language: "rust".into(),
                    added: vec![],
                    removed: vec![],
                    modified: vec![],
                    internal_only: true,
                    parse_fallback: false,
                },
                FileSemanticDiff {
                    path: "src/bad.rs".into(),
                    language: "rust".into(),
                    added: vec![],
                    removed: vec![],
                    modified: vec![],
                    internal_only: false,
                    parse_fallback: true,
                },
            ],
            total_added: 1,
            total_removed: 1,
            total_modified: 1,
            internal_only_files: 1,
            truncated_files: 2,
        };
        let sd_md = render_semantic_ast_diff_markdown(&sd, redact).unwrap();
        assert!(sd_md.contains("<details open>"));
        assert!(
            sd_md
                .contains("`+1` added · `~1` modified · `-1` removed/breaking · `1` internal-only")
        );
        assert!(sd_md.contains("[REDACTED_BY_SUMEX]"));
        assert!(!sd_md.contains(&dyn_secret));
        assert!(sd_md.contains("internal-only"));
        assert!(sd_md.contains("parse fallback"));
        assert!(sd_md.contains("2 additional source file(s) omitted"));

        let truncated_only = SemanticDiffSummary {
            truncated_files: 1,
            ..Default::default()
        };
        let trunc_md = render_semantic_ast_diff_markdown(&truncated_only, redact).unwrap();
        assert!(trunc_md.contains("1 additional source file(s) omitted"));

        // Removed-only and modified-only both open <details open>.
        let removed_only = SemanticDiffSummary {
            files: vec![FileSemanticDiff {
                path: "src/rem.rs".into(),
                language: "rust".into(),
                added: vec![],
                removed: (0..13).map(|i| format!("pub fn r{i}()")).collect(),
                modified: vec![],
                internal_only: false,
                parse_fallback: false,
            }],
            total_added: 0,
            total_removed: 13,
            total_modified: 0,
            internal_only_files: 0,
            truncated_files: 0,
        };
        let rem_md = render_semantic_ast_diff_markdown(&removed_only, redact).unwrap();
        assert!(rem_md.contains("<details open>"));
        assert!(rem_md.contains("1 more signature change(s) omitted"));
        assert!(!rem_md.contains("additional source file(s) omitted"));

        let modified_only = SemanticDiffSummary {
            files: vec![FileSemanticDiff {
                path: "src/mod.rs".into(),
                language: "rust".into(),
                added: vec![],
                removed: vec![],
                modified: (0..13)
                    .map(|i| ModifiedSignature {
                        symbol_key: format!("fn:m{i}"),
                        before: format!("pub fn m{i}()"),
                        after: format!("pub fn m{i}(x: u8)"),
                    })
                    .collect(),
                internal_only: false,
                parse_fallback: false,
            }],
            total_added: 0,
            total_removed: 0,
            total_modified: 13,
            internal_only_files: 0,
            truncated_files: 0,
        };
        let mod_md = render_semantic_ast_diff_markdown(&modified_only, redact).unwrap();
        assert!(mod_md.contains("<details open>"));
        assert!(mod_md.contains("1 more signature change(s) omitted"));

        // Exact MAX_SEMANTIC_SIGS_PER_FILE (12) omits the truncation footer.
        let exact_12 = SemanticDiffSummary {
            files: vec![FileSemanticDiff {
                path: "src/exact.rs".into(),
                language: "rust".into(),
                added: (0..12).map(|i| format!("pub fn e{i}()")).collect(),
                removed: vec![],
                modified: vec![],
                internal_only: false,
                parse_fallback: false,
            }],
            total_added: 12,
            total_removed: 0,
            total_modified: 0,
            internal_only_files: 0,
            truncated_files: 0,
        };
        let exact_12_md = render_semantic_ast_diff_markdown(&exact_12, redact).unwrap();
        assert!(exact_12_md.contains("<details>\n"));
        assert!(!exact_12_md.contains("more signature change(s) omitted"));

        // Non-breaking addition keeps <details> collapsed.
        let added_only = SemanticDiffSummary {
            files: vec![FileSemanticDiff {
                path: "src/new.rs".into(),
                language: "rust".into(),
                added: (0..14).map(|i| format!("pub fn f{i}()")).collect(),
                removed: vec![],
                modified: vec![],
                internal_only: false,
                parse_fallback: false,
            }],
            total_added: 14,
            total_removed: 0,
            total_modified: 0,
            internal_only_files: 0,
            truncated_files: 0,
        };
        let added_md = render_semantic_ast_diff_markdown(&added_only, redact).unwrap();
        assert!(added_md.contains("<details>\n"));
        assert!(added_md.contains("2 more signature change(s) omitted"));

        let res = RunResult {
            run_id: "r1".into(),
            repo_id: "acme/r".into(),
            base_commit: "abc".into(),
            virtual_tree_hash: "sha256:t".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 10,
            policy: PolicyEvaluation {
                risk_level: RiskLevel::Medium,
                decision: PolicyDecision::HumanReviewRequired,
                violations: vec![],
                blast_radius_score: 0.6,
                blast_radius_contributors: vec![],
            },
            steps: vec![],
            diagnostics: reports,
            eval_verdicts: verdicts,
            provenance_cas_hash: "sha256:p".into(),
            provenance_bundle_cas_hash: None,
        };
        let addendum = render_policy_review_addendum(&res, Some(&sd));
        assert!(
            addendum.contains(
                "**Semantic AST Diff:** `+1` added, `~1` modified, `-1` removed/breaking"
            )
        );
        assert!(addendum.contains("**Eval Verdicts:** `1/2` passed"));
        assert!(addendum.contains("**AppSec & SARIF:** `18` finding(s)"));
        assert!(addendum.contains("`ACT`: 1"));

        let empty_sd = SemanticDiffSummary::default();
        let empty_res = RunResult {
            diagnostics: vec![],
            eval_verdicts: vec![],
            ..res.clone()
        };
        let empty_add = render_policy_review_addendum(&empty_res, Some(&empty_sd));
        assert!(!empty_add.contains("Semantic AST Diff"));
        assert!(!empty_add.contains("Eval Verdicts"));
        assert!(!empty_add.contains("AppSec & SARIF"));

        let trunc_add = render_policy_review_addendum(&empty_res, Some(&truncated_only));
        assert!(trunc_add.contains("Semantic AST Diff"));

        let plain_res = RunResult {
            diagnostics: vec![mk_report(
                None,
                vec![mk_diag(
                    "p1",
                    "security",
                    "error",
                    Some("S1"),
                    None,
                    "m",
                    None,
                )],
            )],
            eval_verdicts: vec![],
            ..res
        };
        let plain_add = render_policy_review_addendum(&plain_res, None);
        assert!(plain_add.contains("`1` finding(s) (`1` error, `0` warning, `0` notice)"));
        assert!(!plain_add.contains("Semantic AST Diff"));
        assert!(!plain_add.contains("Eval Verdicts"));
    }

    #[test]
    fn wave_d1_eval_verdicts_table_caps_at_20_rows() {
        let mk = |n: usize| -> Vec<EvalVerdict> {
            (0..n)
                .map(|i| EvalVerdict {
                    eval_id: format!("ev-{i:02}"),
                    model: "m".into(),
                    passed: i % 2 == 0,
                    score: 0.75,
                    reasoning: format!("reason-{i}"),
                })
                .collect()
        };
        let exact_20 = render_eval_verdicts_markdown(&mk(20), |s| s.to_string()).unwrap();
        assert!(exact_20.contains("ev-19"));
        assert!(!exact_20.contains("additional eval verdict(s) omitted"));

        let over_23 = render_eval_verdicts_markdown(&mk(23), |s| s.to_string()).unwrap();
        assert!(over_23.contains("ev-19"));
        assert!(!over_23.contains("ev-20"));
        assert!(over_23.contains("_... 3 additional eval verdict(s) omitted._"));
    }

    #[test]
    fn issue_337_policy_review_addendum_reports_advisory_warnings() {
        let res = RunResult {
            run_id: "r-adv".into(),
            repo_id: "acme/app".into(),
            base_commit: "abc".into(),
            virtual_tree_hash: "def".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 42,
            policy: PolicyEvaluation {
                decision: PolicyDecision::Allow,
                risk_level: RiskLevel::Low,
                blast_radius_score: 0.1,
                blast_radius_contributors: vec![],
                violations: vec![],
            },
            steps: vec![crate::engine::RunStepResult {
                step_id: "mut-adv".into(),
                state: "ADVISORY_FAILED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 10,
                exit_code: 2,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:adv".into(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
                advisory: true,
                queue_wait_ms: 0,
            }],
            diagnostics: vec![],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:p".into(),
            provenance_bundle_cas_hash: None,
        };
        let add = render_policy_review_addendum(&res, None);
        assert!(
            add.contains("- **Advisory Warnings:** `1` non-blocking step(s) failed (`mut-adv`)")
        );
    }
}
