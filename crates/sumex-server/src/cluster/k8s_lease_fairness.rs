// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub(super) const MAX_SHORT_STEP_BYPASSES: u8 = 2;
pub(super) const LONG_RUNNING_STEP_THRESHOLD_MS: u64 = 60_000;
pub(super) const ACTIVE_SIBLING_RELEASE_GRACE_MAX: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LeaseWaiter {
    pub(super) ticket: u64,
    pub(super) step_timeout_ms: u64,
    pub(super) bypass_count: u8,
}

impl LeaseWaiter {
    pub(super) const fn new(ticket: u64, step_timeout_ms: u64) -> Self {
        Self {
            ticket,
            step_timeout_ms,
            bypass_count: 0,
        }
    }
}

pub(super) fn select_next_waiter_ticket(queue: &VecDeque<LeaseWaiter>) -> Option<u64> {
    let oldest = queue.front()?;
    if oldest.bypass_count >= MAX_SHORT_STEP_BYPASSES {
        return Some(oldest.ticket);
    }
    queue
        .iter()
        .min_by_key(|w| (w.step_timeout_ms, w.ticket))
        .map(|w| w.ticket)
}

pub(super) fn claim_waiter_ticket(queue: &mut VecDeque<LeaseWaiter>, claimed_ticket: u64) -> bool {
    let Some(pos) = queue
        .iter()
        .position(|entry| entry.ticket == claimed_ticket)
    else {
        return !queue.is_empty();
    };
    for entry in queue.iter_mut().take(pos) {
        entry.bypass_count = entry.bypass_count.saturating_add(1);
    }
    queue.remove(pos);
    !queue.is_empty()
}

pub(super) fn remove_waiter_ticket(queue: &mut VecDeque<LeaseWaiter>, ticket: u64) -> bool {
    let before = queue.len();
    queue.retain(|entry| entry.ticket != ticket);
    queue.len() < before
}

pub(super) fn is_explicit_long_running_step(step_timeout_ms: u64, wait_timeout: Duration) -> bool {
    let wait_ms = u64::try_from(wait_timeout.as_millis()).unwrap_or(u64::MAX);
    step_timeout_ms > wait_ms.max(LONG_RUNNING_STEP_THRESHOLD_MS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PoolBWaitDeadlines {
    pub(super) wait_deadline: Instant,
    pub(super) base_hard_deadline: Instant,
}

impl PoolBWaitDeadlines {
    pub(super) fn new(wait_start: Instant, wait_timeout: Duration) -> Self {
        Self {
            wait_deadline: wait_start + wait_timeout,
            base_hard_deadline: wait_start + wait_timeout.saturating_mul(2),
        }
    }

    pub(super) fn on_progress(&mut self, now: Instant, wait_timeout: Duration) {
        self.wait_deadline = (now + wait_timeout).min(self.base_hard_deadline);
    }

    pub(super) fn resolve_effective(
        &mut self,
        now: Instant,
        wait_start: Instant,
        wait_timeout: Duration,
        soonest_active_deadline: Option<Instant>,
        active_hard_cap: Duration,
    ) -> Instant {
        let base_effective = self.wait_deadline.min(self.base_hard_deadline);
        let Some(active_dl) = soonest_active_deadline.filter(|&dl| dl > now) else {
            return base_effective;
        };
        let grace = (wait_timeout / 4).min(ACTIVE_SIBLING_RELEASE_GRACE_MAX);
        let hard_cap = wait_start + wait_timeout.saturating_mul(2).max(active_hard_cap);
        let effective = (active_dl + grace).max(base_effective).min(hard_cap);
        self.wait_deadline = self.wait_deadline.max(effective);
        self.base_hard_deadline = self.base_hard_deadline.max(effective);
        effective
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compute_effective_pool_b_wait_deadline(
        now: Instant,
        wait_start: Instant,
        wait_deadline: Instant,
        wait_timeout: Duration,
        soonest_active_deadline: Option<Instant>,
        active_hard_cap: Duration,
    ) -> Instant {
        let mut dl = PoolBWaitDeadlines {
            wait_deadline,
            base_hard_deadline: wait_start + wait_timeout.saturating_mul(2),
        };
        dl.resolve_effective(
            now,
            wait_start,
            wait_timeout,
            soonest_active_deadline,
            active_hard_cap,
        )
    }

    #[test]
    fn select_next_waiter_prefers_short_steps_until_bypass_cap() {
        let mut q = VecDeque::new();
        assert_eq!(select_next_waiter_ticket(&q), None);

        q.push_back(LeaseWaiter::new(10, 120_000));
        q.push_back(LeaseWaiter::new(11, 120_000));
        assert_eq!(select_next_waiter_ticket(&q), Some(10));

        q.push_back(LeaseWaiter::new(12, 10_000));
        q.push_back(LeaseWaiter::new(13, 10_000));
        assert_eq!(select_next_waiter_ticket(&q), Some(12));

        // Still allowed to bypass when bypass_count == MAX_SHORT_STEP_BYPASSES - 1.
        q[0].bypass_count = MAX_SHORT_STEP_BYPASSES - 1;
        assert_eq!(select_next_waiter_ticket(&q), Some(12));

        // Exact cap and above cap unconditionally promote oldest waiter.
        q[0].bypass_count = MAX_SHORT_STEP_BYPASSES;
        assert_eq!(select_next_waiter_ticket(&q), Some(10));
        q[0].bypass_count = MAX_SHORT_STEP_BYPASSES + 1;
        assert_eq!(select_next_waiter_ticket(&q), Some(10));
    }

    #[test]
    fn claim_and_remove_waiter_ticket_track_bypasses_accurately() {
        let mut q = VecDeque::from([
            LeaseWaiter::new(1, 120_000),
            LeaseWaiter::new(2, 60_000),
            LeaseWaiter::new(3, 5_000),
            LeaseWaiter::new(4, 5_000),
        ]);

        // Claiming ticket 3 increments only strictly older tickets (1 and 2).
        assert!(claim_waiter_ticket(&mut q, 3));
        assert_eq!(
            q.iter()
                .map(|w| (w.ticket, w.bypass_count))
                .collect::<Vec<_>>(),
            vec![(1, 1), (2, 1), (4, 0)]
        );

        // Removing an absent ticket does not mutate state and returns false.
        assert!(!remove_waiter_ticket(&mut q, 99));
        assert_eq!(q.len(), 3);

        // Removing existing ticket preserves bypass counts on remaining entries.
        assert!(remove_waiter_ticket(&mut q, 2));
        assert_eq!(
            q.iter()
                .map(|w| (w.ticket, w.bypass_count))
                .collect::<Vec<_>>(),
            vec![(1, 1), (4, 0)]
        );

        // Claiming an absent ticket leaves queue unchanged and returns whether entries remain.
        assert!(claim_waiter_ticket(&mut q, 999));
        assert_eq!(q.len(), 2);

        // Claiming the oldest ticket does not increment newer entries.
        assert!(claim_waiter_ticket(&mut q, 1));
        assert_eq!(
            q.iter()
                .map(|w| (w.ticket, w.bypass_count))
                .collect::<Vec<_>>(),
            vec![(4, 0)]
        );

        // Claiming the last ticket returns false (queue empty).
        assert!(!claim_waiter_ticket(&mut q, 4));
        assert!(q.is_empty());
        assert!(!claim_waiter_ticket(&mut q, 4));
    }

    #[test]
    fn explicit_long_running_step_boundaries() {
        assert!(!is_explicit_long_running_step(
            60_000,
            Duration::from_millis(300)
        ));
        assert!(is_explicit_long_running_step(
            60_001,
            Duration::from_millis(300)
        ));
        assert!(!is_explicit_long_running_step(
            1_800_000,
            Duration::from_secs(1800)
        ));
        assert!(is_explicit_long_running_step(
            1_800_001,
            Duration::from_secs(1800)
        ));
        assert!(is_explicit_long_running_step(
            3_600_000,
            Duration::from_secs(1800)
        ));
    }

    #[test]
    fn effective_pool_b_wait_deadline_respects_grace_and_hard_caps() {
        let base = Instant::now();
        let wait_start = base;
        let now = base + Duration::from_secs(10);
        let wait_timeout = Duration::from_secs(40);
        let base_hard = wait_start + wait_timeout * 2; // +80s

        // None: clamps to base_hard.
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_start + Duration::from_secs(50),
                wait_timeout,
                None,
                Duration::from_secs(200),
            ),
            wait_start + Duration::from_secs(50)
        );
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_start + Duration::from_secs(120),
                wait_timeout,
                None,
                Duration::from_secs(200),
            ),
            base_hard
        );

        // Active deadline == now or in the past: returns base_effective.
        let wait_dl = wait_start + Duration::from_secs(40);
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_dl,
                wait_timeout,
                Some(now),
                Duration::from_secs(200),
            ),
            wait_dl
        );
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_dl,
                wait_timeout,
                Some(now - Duration::from_millis(1)),
                Duration::from_secs(200),
            ),
            wait_dl
        );

        // Active deadline == now where now + grace (+45s) would exceed wait_dl (+40s):
        // must still return base_effective (+40s), killing `>` -> `>=`.
        let near_now = base + Duration::from_secs(35);
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                near_now,
                wait_start,
                wait_dl,
                wait_timeout,
                Some(near_now),
                Duration::from_secs(200),
            ),
            wait_dl
        );

        // Short active deadline (+20s + 10s grace = +30s < +40s): keeps base_effective (+40s).
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_dl,
                wait_timeout,
                Some(wait_start + Duration::from_secs(20)),
                Duration::from_secs(200),
            ),
            wait_dl
        );

        // Small wait_timeout=40s uses exact grace=10s (40s / 4): +100s + 10s = +110s.
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_dl,
                wait_timeout,
                Some(wait_start + Duration::from_secs(100)),
                Duration::from_secs(200),
            ),
            wait_start + Duration::from_secs(110)
        );

        // Large wait_timeout=1800s caps grace at ACTIVE_SIBLING_RELEASE_GRACE_MAX (30s).
        let big_wait = Duration::from_secs(1800);
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_start + big_wait,
                big_wait,
                Some(wait_start + Duration::from_secs(3700)),
                Duration::from_secs(6000),
            ),
            wait_start + Duration::from_secs(3730)
        );

        // Clamps to hard_cap when active_dl + grace exceeds it.
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_dl,
                wait_timeout,
                Some(wait_start + Duration::from_secs(250)),
                Duration::from_secs(200),
            ),
            wait_start + Duration::from_secs(200)
        );

        // active_hard_cap below wait_timeout * 2 still preserves wait_timeout * 2 floor.
        assert_eq!(
            compute_effective_pool_b_wait_deadline(
                now,
                wait_start,
                wait_dl,
                wait_timeout,
                Some(wait_start + Duration::from_secs(120)),
                Duration::from_secs(30),
            ),
            base_hard
        );
    }

    #[test]
    fn issue_359_wait_deadlines_advance_monotonically_without_snap_back() {
        let wait_start = Instant::now();
        let wait_timeout = Duration::from_secs(40);
        let mut dl = PoolBWaitDeadlines::new(wait_start, wait_timeout);
        assert_eq!(dl.wait_deadline, wait_start + Duration::from_secs(40));
        assert_eq!(dl.base_hard_deadline, wait_start + Duration::from_secs(80));

        // Progress below base_hard_deadline advances wait_deadline cleanly.
        dl.on_progress(wait_start + Duration::from_secs(20), wait_timeout);
        assert_eq!(dl.wait_deadline, wait_start + Duration::from_secs(60));
        assert_eq!(dl.base_hard_deadline, wait_start + Duration::from_secs(80));

        // Progress past base_hard_deadline clamps to base_hard_deadline.
        dl.on_progress(wait_start + Duration::from_secs(60), wait_timeout);
        assert_eq!(dl.wait_deadline, wait_start + Duration::from_secs(80));

        // Long sibling raises both wait_deadline and base_hard_deadline to +110s.
        let eff = dl.resolve_effective(
            wait_start + Duration::from_secs(10),
            wait_start,
            wait_timeout,
            Some(wait_start + Duration::from_secs(100)),
            Duration::from_secs(200),
        );
        assert_eq!(eff, wait_start + Duration::from_secs(110));
        assert_eq!(dl.wait_deadline, wait_start + Duration::from_secs(110));
        assert_eq!(dl.base_hard_deadline, wait_start + Duration::from_secs(110));

        // Subsequent handoff gap (None) keeps +110s instead of snapping back to +40s/+80s.
        let eff_gap = dl.resolve_effective(
            wait_start + Duration::from_secs(95),
            wait_start,
            wait_timeout,
            None,
            Duration::from_secs(200),
        );
        assert_eq!(eff_gap, wait_start + Duration::from_secs(110));

        // Progress after extension stays clamped at the raised base_hard_deadline (+110s).
        dl.on_progress(wait_start + Duration::from_secs(100), wait_timeout);
        assert_eq!(dl.wait_deadline, wait_start + Duration::from_secs(110));

        // Active sibling beyond hard_cap (+250s + 10s > +200s) still clamps at +200s.
        let eff_cap = dl.resolve_effective(
            wait_start + Duration::from_secs(100),
            wait_start,
            wait_timeout,
            Some(wait_start + Duration::from_secs(250)),
            Duration::from_secs(200),
        );
        assert_eq!(eff_cap, wait_start + Duration::from_secs(200));
        assert_eq!(dl.wait_deadline, wait_start + Duration::from_secs(200));
        assert_eq!(dl.base_hard_deadline, wait_start + Duration::from_secs(200));
    }
}
