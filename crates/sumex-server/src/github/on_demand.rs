// SPDX-License-Identifier: Apache-2.0

//! Parser and DAG eligibility validator for trusted PR `/test <step-id>` commands.

#[cfg(test)]
use super::actor::is_trusted_recheck_commenter;
#[cfg(test)]
use super::api::GhIssueComment;
use std::collections::HashSet;
use sumex_core::{DagSpec, Stage, dag::validate_identifier};

pub(super) const MAX_ON_DEMAND_STEPS_PER_COMMAND: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ParsedTestCommand {
    Valid(Vec<String>),
    Rejected { reason: String },
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct UnhandledTestComments {
    pub(super) untrusted: Vec<(u64, String)>,
    pub(super) latest_trusted: Option<(u64, String, ParsedTestCommand)>,
    pub(super) max_seen_id: Option<u64>,
}

pub(super) fn parse_test_comment_command(body: &str) -> Option<ParsedTestCommand> {
    if super::sticky_comment::is_sumex_comment_marker_body(body) {
        return None;
    }
    let mut fence: Option<(char, usize)> = None;
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if let Some((fc, flen)) = fence {
            let count = trimmed.chars().take_while(|&c| c == fc).count();
            if count >= flen && trimmed.chars().all(|c| c == fc) {
                fence = None;
            }
            continue;
        }
        if let Some(first) = trimmed.chars().next()
            && (first == '`' || first == '~')
        {
            let count = trimmed.chars().take_while(|&c| c == first).count();
            if count >= 3 {
                fence = Some((first, count));
                continue;
            }
        }
        if trimmed.starts_with('>') {
            continue;
        }
        let Some(rest) = match_test_command_prefix(trimmed) else {
            continue;
        };
        return Some(parse_step_id_list(rest));
    }
    None
}

fn match_test_command_prefix(line: &str) -> Option<&str> {
    let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
    let head = parts.next()?.to_ascii_lowercase();
    let tail = parts.next().unwrap_or("").trim_start();
    if head == "/test" {
        return Some(tail);
    }
    if head == "/sumex" {
        let mut sub = tail.splitn(2, |c: char| c.is_ascii_whitespace());
        let sub_cmd = sub.next()?.to_ascii_lowercase();
        if sub_cmd == "test" {
            return Some(sub.next().unwrap_or("").trim_start());
        }
    }
    None
}

fn parse_step_id_list(raw_args: &str) -> ParsedTestCommand {
    let tokens: Vec<&str> = raw_args
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|tok| !tok.is_empty())
        .collect();
    if tokens.is_empty() {
        return ParsedTestCommand::Rejected {
            reason: "empty /test step list".to_string(),
        };
    }
    if tokens.len() > MAX_ON_DEMAND_STEPS_PER_COMMAND {
        return ParsedTestCommand::Rejected {
            reason: format!(
                "requested {} step(s), exceeding limit {MAX_ON_DEMAND_STEPS_PER_COMMAND}",
                tokens.len()
            ),
        };
    }
    let mut seen = HashSet::new();
    let mut steps = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if let Err(err) = validate_identifier(tok) {
            return ParsedTestCommand::Rejected {
                reason: format!("invalid step identifier '{tok}': {err}"),
            };
        }
        if seen.insert(tok) {
            steps.push(tok.to_string());
        }
    }
    ParsedTestCommand::Valid(steps)
}

#[cfg(test)]
pub(super) fn collect_unhandled_test_comments(
    comments: &[GhIssueComment],
    last_handled_id: u64,
) -> UnhandledTestComments {
    let mut out = UnhandledTestComments::default();
    for c in comments {
        if c.id <= last_handled_id {
            continue;
        }
        let Some(parsed) = c.body.as_deref().and_then(parse_test_comment_command) else {
            continue;
        };
        out.max_seen_id = Some(out.max_seen_id.map_or(c.id, |m| m.max(c.id)));
        let login = c
            .user
            .as_ref()
            .map(|u| u.login.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_string();
        if !is_trusted_recheck_commenter(c) {
            out.untrusted.push((c.id, login));
        } else if out
            .latest_trusted
            .as_ref()
            .is_none_or(|(prev_id, _, _)| c.id > *prev_id)
        {
            out.latest_trusted = Some((c.id, login, parsed));
        }
    }
    out
}

pub(super) fn is_pr_on_demand_stage_allowed(stage: Stage, on_demand: bool) -> bool {
    match stage {
        Stage::PrePr => true,
        Stage::Scheduled | Stage::Eval => on_demand,
        Stage::PostMerge | Stage::Release => false,
    }
}

pub(super) fn resolve_on_demand_target_steps(
    dag: &DagSpec,
    requested_steps: &[String],
) -> std::result::Result<Vec<String>, String> {
    if requested_steps.is_empty() {
        return Err("empty /test step list".to_string());
    }
    if requested_steps.len() > MAX_ON_DEMAND_STEPS_PER_COMMAND {
        return Err(format!(
            "requested {} step(s), exceeding limit {MAX_ON_DEMAND_STEPS_PER_COMMAND}",
            requested_steps.len()
        ));
    }
    for id in requested_steps {
        let Some(spec) = dag.step_by_id(id) else {
            return Err(format!("unknown step '{id}'"));
        };
        if !is_pr_on_demand_stage_allowed(spec.stage, spec.on_demand) {
            return Err(format!(
                "step '{id}' (stage '{}') is not eligible for PR /test execution",
                spec.stage.as_str()
            ));
        }
    }
    let waves = dag
        .plan_for_step_ids(requested_steps)
        .map_err(|e| format!("failed planning /test steps: {e}"))?;
    let planned: Vec<String> = waves.into_iter().flatten().collect();
    for id in &planned {
        let Some(spec) = dag.step_by_id(id) else {
            return Err(format!("unknown transitive step '{id}'"));
        };
        if matches!(spec.stage, Stage::PostMerge | Stage::Release) {
            return Err(format!(
                "transitive dependency '{id}' (stage '{}') is not eligible for PR /test execution",
                spec.stage.as_str()
            ));
        }
    }
    Ok(planned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::api::GhUser;
    use sumex_dsl::evaluate_pipeline_ts;

    fn mk_comment(id: u64, login: &str, assoc: &str, body: &str) -> GhIssueComment {
        GhIssueComment {
            id,
            body: Some(body.into()),
            user: Some(GhUser {
                login: login.into(),
                user_type: Some("User".into()),
            }),
            author_association: Some(assoc.into()),
            performed_via_github_app: None,
            created_at: None,
        }
    }

    #[test]
    fn parses_valid_and_rejects_invalid_test_commands() {
        assert_eq!(parse_test_comment_command("hello world"), None);
        assert_eq!(parse_test_comment_command("/recheck"), None);
        assert_eq!(parse_test_comment_command("/sumex rerun"), None);
        assert_eq!(parse_test_comment_command("/testing foo"), None);
        assert_eq!(
            parse_test_comment_command("<!-- sumex-ci-evidence -->\n/test deep-fuzz"),
            None
        );
        assert_eq!(
            parse_test_comment_command("<!-- sumex-ci-ondemand -->\n/test deep-fuzz"),
            None
        );
        assert_eq!(parse_test_comment_command("> /test deep-fuzz"), None);
        assert_eq!(
            parse_test_comment_command("```\n/test deep-fuzz\n```"),
            None
        );
        assert_eq!(
            parse_test_comment_command("~~~\n/test deep-fuzz\n~~~"),
            None
        );
        assert_eq!(
            parse_test_comment_command("````\n```\n/test deep-fuzz\n```\n````\n/TEST Deep-Fuzz"),
            Some(ParsedTestCommand::Valid(vec!["Deep-Fuzz".into()]))
        );
        assert_eq!(
            parse_test_comment_command("```text\nhi\n```\n/SUMEX  Test  step-a, step-b step-a"),
            Some(ParsedTestCommand::Valid(vec![
                "step-a".into(),
                "step-b".into()
            ]))
        );
        // Fence mismatch (char or shorter length) stays inside fence; trailing non-fence char keeps fence open.
        assert_eq!(
            parse_test_comment_command("```\n~~~\n/test deep-fuzz\n```"),
            None
        );
        assert_eq!(
            parse_test_comment_command("````\n```\n/test deep-fuzz\n````"),
            None
        );
        assert_eq!(
            parse_test_comment_command("```\n```not-close\n/test deep-fuzz\n```"),
            None
        );
        assert_eq!(
            parse_test_comment_command("``\n/test deep-fuzz"),
            Some(ParsedTestCommand::Valid(vec!["deep-fuzz".into()]))
        );

        // Empty list rejected.
        assert!(matches!(
            parse_test_comment_command("/test"),
            Some(ParsedTestCommand::Rejected { .. })
        ));
        assert!(matches!(
            parse_test_comment_command("/sumex test   ,  "),
            Some(ParsedTestCommand::Rejected { .. })
        ));

        // Exact cap boundary: 8 accepted, 9 rejected.
        let eight = (0..MAX_ON_DEMAND_STEPS_PER_COMMAND)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            parse_test_comment_command(&format!("/test {eight}")),
            Some(ParsedTestCommand::Valid(
                (0..MAX_ON_DEMAND_STEPS_PER_COMMAND)
                    .map(|i| format!("s{i}"))
                    .collect()
            ))
        );
        let nine = (0..=MAX_ON_DEMAND_STEPS_PER_COMMAND)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(matches!(
            parse_test_comment_command(&format!("/test {nine}")),
            Some(ParsedTestCommand::Rejected { .. })
        ));

        // Shell metacharacters / traversal / leading dash rejected fail-closed.
        for bad in [
            "/test foo;id",
            "/test foo|bar",
            "/test $(whoami)",
            "/test ../escape",
            "/test -bad",
            "/test a/b",
            "/test `id`",
        ] {
            assert!(
                matches!(
                    parse_test_comment_command(bad),
                    Some(ParsedTestCommand::Rejected { .. })
                ),
                "expected rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn collects_unhandled_comments_respecting_trust_cursor_and_newest_id() {
        let mut anon = mk_comment(12, "", "CONTRIBUTOR", "/test s1");
        anon.user = None;
        let comments = vec![
            mk_comment(5, "owner", "OWNER", "/test old-step"),
            mk_comment(10, "ext", "CONTRIBUTOR", "/test s1"),
            mk_comment(11, "owner", "OWNER", "/test s2"),
            anon,
            mk_comment(13, "owner", "OWNER", "/test s3"),
            // Duplicate id 13 appearing later must NOT overwrite the first entry.
            mk_comment(13, "owner", "OWNER", "/test dup-should-not-overwrite"),
            mk_comment(14, "owner", "OWNER", "just chatting"),
            // Older trusted id appearing later in array must NOT overwrite id 13.
            mk_comment(11, "owner", "OWNER", "/test stale"),
        ];
        let got = collect_unhandled_test_comments(&comments, 5);
        assert_eq!(got.max_seen_id, Some(13));
        assert_eq!(
            got.untrusted,
            vec![(10, "ext".into()), (12, "unknown".into())]
        );
        assert_eq!(
            got.latest_trusted,
            Some((
                13,
                "owner".into(),
                ParsedTestCommand::Valid(vec!["s3".into()])
            ))
        );
    }

    #[test]
    fn resolves_eligible_on_demand_and_pre_pr_steps_and_rejects_others() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "on-demand-eligibility",
                steps: [
                    step("prep", { command: ["true"], stage: "pre_pr" }),
                    step("unit", { command: ["true"], stage: "pre_pr", depends_on: ["prep"] }),
                    step("fuzz", { command: ["true"], stage: "pre_pr", on_demand: true, depends_on: ["prep"] }),
                    step("nightly-opt", { command: ["true"], stage: "scheduled", on_demand: true }),
                    step("release-pub", { command: ["true"], stage: "release" }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).unwrap();

        assert!(resolve_on_demand_target_steps(&dag, &[]).is_err());
        let too_many: Vec<String> = (0..=MAX_ON_DEMAND_STEPS_PER_COMMAND)
            .map(|_| "prep".into())
            .collect();
        assert!(resolve_on_demand_target_steps(&dag, &too_many).is_err());
        assert!(resolve_on_demand_target_steps(&dag, &["nope".into()]).is_err());
        assert!(resolve_on_demand_target_steps(&dag, &["release-pub".into()]).is_err());

        // Exact cap (8) succeeds and deduplicates transitive prerequisites.
        let eight: Vec<String> = (0..MAX_ON_DEMAND_STEPS_PER_COMMAND)
            .map(|_| "unit".into())
            .collect();
        assert_eq!(
            resolve_on_demand_target_steps(&dag, &eight).unwrap(),
            vec!["prep", "unit"]
        );
        assert_eq!(
            resolve_on_demand_target_steps(&dag, &["fuzz".into()]).unwrap(),
            vec!["prep", "fuzz"]
        );
        assert_eq!(
            resolve_on_demand_target_steps(&dag, &["nightly-opt".into()]).unwrap(),
            vec!["nightly-opt"]
        );
        assert_eq!(
            resolve_on_demand_target_steps(&dag, &["unit".into()]).unwrap(),
            vec!["prep", "unit"]
        );
    }

    #[test]
    fn issue_360_stage_truth_table_and_transitive_stage_boundaries() {
        for (stage, on_demand, expected) in [
            (Stage::PrePr, false, true),
            (Stage::PrePr, true, true),
            (Stage::Scheduled, false, false),
            (Stage::Scheduled, true, true),
            (Stage::Eval, false, false),
            (Stage::Eval, true, true),
            (Stage::PostMerge, false, false),
            (Stage::PostMerge, true, false),
            (Stage::Release, false, false),
            (Stage::Release, true, false),
        ] {
            assert_eq!(
                is_pr_on_demand_stage_allowed(stage, on_demand),
                expected,
                "unexpected result for ({stage:?}, on_demand={on_demand})"
            );
        }

        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "transitive-boundaries",
                steps: [
                    step("pm-base", { command: ["true"], stage: "post_merge" }),
                    step("rel-base", { command: ["true"], stage: "release" }),
                    step("sched-base", { command: ["true"], stage: "scheduled", schedule: { cron: "0 3 * * *" } }),
                    step("eval-opt", { command: ["true"], stage: "eval", on_demand: true }),
                    step("pm-opt", { command: ["true"], stage: "post_merge", on_demand: true }),
                    step("rel-opt", { command: ["true"], stage: "release", on_demand: true }),
                    step("eval-via-pm", { command: ["true"], stage: "eval", on_demand: true, depends_on: ["pm-base"] }),
                    step("sched-via-sched", { command: ["true"], stage: "scheduled", on_demand: true, depends_on: ["sched-base"] }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).unwrap();

        assert_eq!(
            resolve_on_demand_target_steps(&dag, &["eval-opt".into()]).unwrap(),
            vec!["eval-opt"]
        );
        assert!(resolve_on_demand_target_steps(&dag, &["pm-opt".into()]).is_err());
        assert!(resolve_on_demand_target_steps(&dag, &["rel-opt".into()]).is_err());
        let pm_err = resolve_on_demand_target_steps(&dag, &["eval-via-pm".into()]).unwrap_err();
        assert!(pm_err.contains("pm-base") && pm_err.contains("post_merge"));
        let ts_rel_dep = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "release-dep-rejected",
                steps: [
                    step("rel-base", { command: ["true"], stage: "release" }),
                    step("pre-via-rel", { command: ["true"], stage: "pre_pr", on_demand: true, depends_on: ["rel-base"] }),
                ],
            });
        "#;
        let rel_err = evaluate_pipeline_ts(ts_rel_dep).unwrap_err().to_string();
        assert!(rel_err.contains("rel-base") && rel_err.contains("release"));
        // Scheduled non-on-demand transitive dependency remains allowed when requested step is scheduled/on_demand.
        assert_eq!(
            resolve_on_demand_target_steps(&dag, &["sched-via-sched".into()]).unwrap(),
            vec!["sched-base", "sched-via-sched"]
        );
    }
}
