// SPDX-License-Identifier: Apache-2.0

use proptest::prelude::*;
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
}
