// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};

/// Minimum allowed periodic schedule interval in seconds.
pub const MIN_SCHEDULE_INTERVAL_SECS: u64 = 1;
/// Maximum allowed periodic schedule interval in seconds (365 days).
pub const MAX_SCHEDULE_INTERVAL_SECS: u64 = 31_536_000;

#[derive(Debug, Clone)]
struct CronField {
    allowed: Vec<bool>,
    offset: u8,
    is_wildcard: bool,
}

impl CronField {
    fn parse(expr: &str, min: u8, max: u8, wrap_seven_to_zero: bool) -> Result<Self> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            anyhow::bail!("empty cron field");
        }
        let size = (max - min + 1) as usize;
        let mut allowed = vec![false; size];
        let max_input = if wrap_seven_to_zero { 7 } else { max };

        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                anyhow::bail!("empty list item in cron field '{expr}'");
            }
            let (range_part, step) = if let Some((lhs, rhs)) = part.split_once('/') {
                let s: u8 = rhs
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid cron step '{rhs}'"))?;
                if s == 0 {
                    anyhow::bail!("cron step must be > 0 in '{expr}'");
                }
                (lhs.trim(), s)
            } else {
                (part, 1u8)
            };

            let (start, end) = if range_part == "*" {
                (min, max)
            } else if let Some((s_str, e_str)) = range_part.split_once('-') {
                let s: u8 = s_str
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid range start '{s_str}'"))?;
                let e: u8 = e_str
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid range end '{e_str}'"))?;
                if s > e {
                    anyhow::bail!("cron range start > end in '{expr}'");
                }
                (s, e)
            } else {
                let v: u8 = range_part
                    .parse()
                    .with_context(|| format!("invalid cron value '{range_part}'"))?;
                let end = if part.contains('/') {
                    if wrap_seven_to_zero && v == 7 { 7 } else { max }
                } else {
                    v
                };
                (v, end)
            };

            if start < min || end > max_input {
                anyhow::bail!("cron value out of range {min}..={max_input} in '{expr}'");
            }

            let mut v = start;
            while v <= end {
                let normalized = if wrap_seven_to_zero && v == 7 { 0 } else { v };
                if let Some(slot) = normalized.checked_sub(min).map(usize::from)
                    && let Some(entry) = allowed.get_mut(slot)
                {
                    *entry = true;
                }
                match v.checked_add(step) {
                    Some(next) => v = next,
                    None => break,
                }
            }
        }

        let is_wildcard = allowed.iter().all(|&b| b);

        Ok(Self {
            allowed,
            offset: min,
            is_wildcard,
        })
    }

    fn contains(&self, value: u8) -> bool {
        if value < self.offset {
            return false;
        }
        self.allowed
            .get((value - self.offset) as usize)
            .copied()
            .unwrap_or(false)
    }
}

/// Standard 5-field UTC cron schedule (`minute hour dom month dow`).
#[derive(Debug, Clone)]
pub struct CronSchedule {
    minute: CronField,
    hour: CronField,
    day_of_month: CronField,
    month: CronField,
    day_of_week: CronField,
}

impl CronSchedule {
    /// Parses a 5-field UTC cron expression (e.g. `*/15 3 * * 1-5`).
    pub fn parse(expr: &str) -> Result<Self> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        let [minute_raw, hour_raw, dom_raw, month_raw, dow_raw] = fields.as_slice() else {
            anyhow::bail!(
                "expected 5-field cron expression ('min hour dom month dow'), got {}",
                fields.len()
            );
        };
        Ok(Self {
            minute: CronField::parse(minute_raw, 0, 59, false)?,
            hour: CronField::parse(hour_raw, 0, 23, false)?,
            day_of_month: CronField::parse(dom_raw, 1, 31, false)?,
            month: CronField::parse(month_raw, 1, 12, false)?,
            day_of_week: CronField::parse(dow_raw, 0, 6, true)?,
        })
    }

    /// Returns `true` when `unix_secs` falls within a UTC minute matching this schedule.
    pub fn matches_unix_secs(&self, unix_secs: u64) -> bool {
        let total_mins = unix_secs / 60;
        let minute = (total_mins % 60) as u8;
        let total_hours = total_mins / 60;
        let hour = (total_hours % 24) as u8;
        let days = (total_hours / 24) as i64;
        // Unix epoch 1970-01-01 was a Thursday (4 where 0 = Sunday)
        let weekday = (days + 4).rem_euclid(7) as u8;
        let (_, month, day) = civil_from_days(days);

        if !self.minute.contains(minute) || !self.hour.contains(hour) || !self.month.contains(month)
        {
            return false;
        }

        let dom_match = self.day_of_month.contains(day);
        let dow_match = self.day_of_week.contains(weekday);
        if !self.day_of_month.is_wildcard && !self.day_of_week.is_wildcard {
            dom_match || dow_match
        } else {
            dom_match && dow_match
        }
    }
}

/// Converts days since 1970-01-01 to proleptic Gregorian `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u8, d as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_schedule_parses_and_matches_utc_timestamps() {
        // 2026-03-15 04:30:00 UTC is Sunday (dow 0), 20527 days after 1970-01-01.
        let ts_sun = 20_527 * 86_400 + 4 * 3600 + 30 * 60;
        assert_eq!(civil_from_days(20_527), (2026, 3, 15));
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(-719_468), (0, 3, 1));
        assert_eq!(civil_from_days(-719_469), (0, 2, 29));
        // 2024-02-29 is 19782 days after 1970-01-01 (leap year check).
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        // 2025-01-01 is 20089 days after 1970-01-01 (mp >= 10, m <= 2 check).
        assert_eq!(civil_from_days(20_089), (2025, 1, 1));
        // 2000-03-01 is 11017 days after 1970-01-01 (400-year era boundary).
        assert_eq!(civil_from_days(11_017), (2000, 3, 1));
        // 1900-03-01 is -25508 days after 1970-01-01 (100-year non-leap boundary).
        assert_eq!(civil_from_days(-25_508), (1900, 3, 1));
        // 2100-03-01 is 47541 days after 1970-01-01 (century non-leap).
        assert_eq!(civil_from_days(47_541), (2100, 3, 1));

        let c1 = CronSchedule::parse("30 4 15 3 *").unwrap();
        assert!(c1.matches_unix_secs(ts_sun));
        assert!(!c1.matches_unix_secs(ts_sun + 60));
        assert!(!c1.matches_unix_secs(ts_sun + 3600));
        assert!(!c1.matches_unix_secs(ts_sun + 86_400));
        assert!(!c1.matches_unix_secs(ts_sun + 31 * 86_400));

        // Sunday as `7` and step/list/range syntax
        let c2 = CronSchedule::parse("*/15 4 * 3 7").unwrap();
        assert!(c2.matches_unix_secs(ts_sun));
        let c_list = CronSchedule::parse("0,30 2-5 15 1-3 0").unwrap();
        assert!(c_list.matches_unix_secs(ts_sun));
        assert!(!c_list.matches_unix_secs(ts_sun + 15 * 60));
        let c_range_step = CronSchedule::parse("10-50/20 4 15 3 *").unwrap();
        assert!(c_range_step.matches_unix_secs(ts_sun));
        assert!(!c_range_step.matches_unix_secs(ts_sun - 10 * 60));
        // Single-value range (s == e) must be accepted (kills `>` -> `>=`).
        let c_eq_range = CronSchedule::parse("5-5 * * * *").unwrap();
        assert!(c_eq_range.matches_unix_secs(5 * 60));
        assert!(!c_eq_range.matches_unix_secs(6 * 60));
        // Exact upper-bound fields (59, 23, 31, 12, 6) ensure `max - min + 1` slot allocation.
        let c_max = CronSchedule::parse("59 23 31 12 6").unwrap();
        // 2022-12-31 is Saturday (dow 6), 19357 days after 1970-01-01.
        assert_eq!(civil_from_days(19_357), (2022, 12, 31));
        assert!(c_max.matches_unix_secs(19_357 * 86_400 + 23 * 3600 + 59 * 60));

        // Standard cron OR semantics when both DOM and DOW are restricted.
        let c3 = CronSchedule::parse("30 4 1 * 0").unwrap();
        assert!(c3.matches_unix_secs(ts_sun));
        let c4 = CronSchedule::parse("30 4 1 * 1").unwrap();
        assert!(!c4.matches_unix_secs(ts_sun));
        let c5 = CronSchedule::parse("30 4 15 * 1").unwrap();
        assert!(c5.matches_unix_secs(ts_sun));

        // Wildcard DOM with restricted DOW uses AND.
        let c6 = CronSchedule::parse("30 4 * * 1").unwrap();
        assert!(!c6.matches_unix_secs(ts_sun));

        // CronField::contains below offset returns false; upper bound (12) is included.
        let month_field = CronField::parse("1-12", 1, 12, false).unwrap();
        assert!(!month_field.contains(0));
        assert!(month_field.contains(1));
        assert!(month_field.contains(12));
        assert!(!month_field.contains(13));
        assert!(CronField::parse("", 0, 59, false).is_err());

        // Validation error paths.
        for bad in [
            "",
            "* * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 0 *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-2 * * * *",
            "1,,2 * * * *",
            "abc * * * *",
            "1/abc * * * *",
            "a-2 * * * *",
            "1-b * * * *",
            "0-255/1 * * * *",
        ] {
            assert!(
                CronSchedule::parse(bad).is_err(),
                "expected error for '{bad}'"
            );
        }
    }

    #[test]
    fn issue_119_red_cron_dow_step_and_wildcard_or_semantics() {
        let sun = 20_527 * 86_400;
        let mon = sun + 86_400;
        let tue = mon + 86_400;
        let wed = tue + 86_400;
        let fri = wed + 2 * 86_400;

        let dow_1_2 = CronSchedule::parse("0 0 * * 1/2").unwrap();
        assert!(!dow_1_2.matches_unix_secs(sun));
        assert!(dow_1_2.matches_unix_secs(mon));
        assert!(!dow_1_2.matches_unix_secs(tue));
        assert!(dow_1_2.matches_unix_secs(wed));
        assert!(dow_1_2.matches_unix_secs(fri));

        let dow_7_2 = CronSchedule::parse("0 0 * * 7/2").unwrap();
        assert!(dow_7_2.matches_unix_secs(sun));
        assert!(!dow_7_2.matches_unix_secs(mon));
        assert!(!dow_7_2.matches_unix_secs(tue));

        let dom_star1_mon = CronSchedule::parse("0 0 */1 * 1").unwrap();
        assert!(dom_star1_mon.matches_unix_secs(mon));
        assert!(!dom_star1_mon.matches_unix_secs(sun));
        assert!(!dom_star1_mon.matches_unix_secs(tue));

        // Ensure 255 step with start=255/u8 overflow boundary in minute field stops cleanly.
        let min_step = CronSchedule::parse("50/250 * * * *").unwrap();
        assert!(min_step.matches_unix_secs(50 * 60));
        assert!(!min_step.matches_unix_secs(51 * 60));
    }
}
