// SPDX-License-Identifier: Apache-2.0

use proptest::prelude::*;
use std::collections::BTreeMap;
use sumex_core::{DagSpec, ScheduleSpec, Stage, StepSpec};
use sumex_server::scheduler::CronSchedule;

fn proptest_cfg() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&c| c > 0)
        .unwrap_or(64);
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn mk_step(id: &str, stage: Stage, deps: Vec<String>, schedule: Option<ScheduleSpec>) -> StepSpec {
    StepSpec {
        id: id.into(),
        name: None,
        stage,
        command: vec!["true".into()],
        commands: vec![],
        workdir: ".".into(),
        depends_on: deps,
        inputs: vec!["**/*".into()],
        interface_inputs: vec![],
        outputs: vec![],
        env_allowlist: vec![],
        env: BTreeMap::new(),
        cache_policy: sumex_core::CachePolicy::Disabled,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: sumex_core::FlakinessConfig::default(),
        resources: sumex_core::ResourceLimits::default(),
        distiller: sumex_core::DistillerKind::Auto,
        isolation: sumex_core::IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule,
    }
}

proptest! {
    #![proptest_config(proptest_cfg())]

    #[test]
    fn cron_schedule_parse_never_panics_and_sunday_zero_seven_equivalent(
        arbitrary in ".*",
        min in 0u8..60,
        hour in 0u8..24,
        dom in 1u8..=28,
        mon in 1u8..=12,
        dow in 0u8..=6,
        ts in 0u64..4_102_444_800,
    ) {
        let _ = CronSchedule::parse(&arbitrary);

        let expr = format!("{min} {hour} {dom} {mon} {dow}");
        let sched = CronSchedule::parse(&expr).expect("generated valid 5-field cron");
        let _ = sched.matches_unix_secs(ts);

        let sun0 = CronSchedule::parse("* * * * 0").expect("dow=0");
        let sun7 = CronSchedule::parse("* * * * 7").expect("dow=7");
        prop_assert_eq!(sun0.matches_unix_secs(ts), sun7.matches_unix_secs(ts));
    }

    #[test]
    fn multi_cadence_groups_and_plans_include_transitive_deps(
        min_a in 0u8..60,
        hour_a in 0u8..24,
        interval_b in sumex_core::MIN_SCHEDULE_INTERVAL_SECS..=sumex_core::MAX_SCHEDULE_INTERVAL_SECS,
        use_top_schedule in any::<bool>(),
    ) {
        let top = use_top_schedule.then(|| ScheduleSpec {
            cron: Some(format!("{min_a} {hour_a} * * 0")),
            interval_secs: None,
        });
        let sched_a = ScheduleSpec {
            cron: Some(format!("{min_a} {hour_a} * * 1")),
            interval_secs: None,
        };
        let sched_b = ScheduleSpec {
            cron: None,
            interval_secs: Some(interval_b),
        };
        let mut steps = vec![
            mk_step("prep", Stage::PrePr, vec![], None),
            mk_step("sa", Stage::Scheduled, vec!["prep".into()], Some(sched_a.clone())),
            mk_step("sb", Stage::Scheduled, vec!["sa".into()], Some(sched_b.clone())),
        ];
        if use_top_schedule {
            steps.push(mk_step("def", Stage::Scheduled, vec!["prep".into()], None));
        } else {
            let mut invalid_steps = steps.clone();
            invalid_steps.push(mk_step("def", Stage::Scheduled, vec!["prep".into()], None));
            let invalid_dag = DagSpec {
                schema_version: "1.0".into(),
                name: "prop-multi-missing-schedule".into(),
                steps: invalid_steps,
                evals: vec![],
                schedule: None,
                concurrency_limits: BTreeMap::new(),
            };
            prop_assert!(invalid_dag.validate_and_plan().is_err());
        }
        let dag = DagSpec {
            schema_version: "1.0".into(),
            name: "prop-multi".into(),
            steps,
            evals: vec![],
            schedule: top.clone(),
            concurrency_limits: BTreeMap::new(),
        };
        dag.validate_and_plan().expect("valid multi-cadence DAG");
        let groups = dag.resolved_schedule_groups();
        let expected_groups = if use_top_schedule { 3 } else { 2 };
        prop_assert_eq!(groups.len(), expected_groups);

        let plan_a: Vec<String> = dag.plan_for_schedule(&sched_a).unwrap().into_iter().flatten().collect();
        prop_assert!(plan_a.contains(&"prep".to_string()));
        prop_assert!(plan_a.contains(&"sa".to_string()));
        prop_assert!(!plan_a.contains(&"sb".to_string()));
        prop_assert!(!plan_a.contains(&"def".to_string()));

        let plan_b: Vec<String> = dag.plan_for_schedule(&sched_b).unwrap().into_iter().flatten().collect();
        prop_assert!(plan_b.contains(&"prep".to_string()));
        prop_assert!(plan_b.contains(&"sa".to_string()));
        prop_assert!(plan_b.contains(&"sb".to_string()));
    }
}
