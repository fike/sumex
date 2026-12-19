use crate::patch::FileDelta;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QueueItemStatus {
    Pending,
    Speculating,
    Merged,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedPatch {
    pub patch_id: String,
    #[serde(default)]
    pub repo_id: String,
    pub base_commit: String,
    pub touched_paths: Vec<String>,
    pub unified_diff: String,
    pub extra_files: Vec<FileDelta>,
    pub status: QueueItemStatus,
}

/// A speculative virtual tree representing the ordered composition of patches `[P1, ..., Pk]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeculativeBatch {
    pub batch_id: String,
    pub patch_ids: Vec<String>,
    pub has_path_conflict: bool,
}

pub const MAX_MERGE_QUEUE_HISTORY: usize = 1024;

/// Optimistic Concurrency Control (OCC) Speculative Merge Queue.
/// Scales merge throughput from O(N * T) toward O(T + log N) by speculating
/// `[P1]`, `[P1+P2]`, `[P1+P2+P3]` in parallel and bisecting/re-speculating only on failure.
#[derive(Debug)]
pub struct SpeculativeMergeQueue {
    queue: VecDeque<QueuedPatch>,
    merged: VecDeque<String>,
    rejected: VecDeque<String>,
    passed_ready: HashSet<String>,
    max_history: usize,
}

impl Default for SpeculativeMergeQueue {
    fn default() -> Self {
        Self::with_max_history(MAX_MERGE_QUEUE_HISTORY)
    }
}

fn push_bounded(buf: &mut VecDeque<String>, max_history: usize, id: String) {
    buf.push_back(id);
    let excess = buf.len().saturating_sub(max_history);
    buf.drain(..excess);
}

impl SpeculativeMergeQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_history(max_history: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            merged: VecDeque::new(),
            rejected: VecDeque::new(),
            passed_ready: HashSet::new(),
            max_history: max_history.max(1),
        }
    }

    /// Enqueues a patch if its `patch_id` is non-empty and not already active, merged, or rejected.
    pub fn enqueue(&mut self, mut patch: QueuedPatch) -> bool {
        if patch.patch_id.trim().is_empty()
            || self.queue.iter().any(|p| p.patch_id == patch.patch_id)
            || self.merged.contains(&patch.patch_id)
            || self.rejected.contains(&patch.patch_id)
        {
            return false;
        }
        patch.status = QueueItemStatus::Pending;
        self.queue.push_back(patch);
        true
    }

    /// Generates speculative prefix batches `[P1]`, `[P1, P2]`, ..., `[P1..Pk]` up to `max_depth`
    /// isolated per `(repo_id, base_commit)` lane so the runner can evaluate them concurrently.
    pub fn plan_speculative_batches(&mut self, max_depth: usize) -> Vec<SpeculativeBatch> {
        let mut lanes: Vec<(String, String)> = Vec::new();
        for item in &self.queue {
            let key = (item.repo_id.clone(), item.base_commit.clone());
            if !lanes.contains(&key) {
                lanes.push(key);
            }
        }

        let mut batches = Vec::new();
        for (lane_repo, lane_base) in lanes {
            let mut prefix_ids = Vec::new();
            let mut seen_paths: HashSet<String> = HashSet::new();
            let mut prefix_has_conflict = false;
            let mut lane_count = 0usize;

            for item in self.queue.iter_mut() {
                if item.repo_id != lane_repo || item.base_commit != lane_base {
                    continue;
                }
                if lane_count >= max_depth {
                    break;
                }
                if item.status == QueueItemStatus::Pending {
                    item.status = QueueItemStatus::Speculating;
                }
                prefix_has_conflict |= item.touched_paths.iter().any(|p| seen_paths.contains(p));
                for p in &item.touched_paths {
                    seen_paths.insert(p.clone());
                }
                prefix_ids.push(item.patch_id.clone());
                lane_count += 1;
                batches.push(SpeculativeBatch {
                    batch_id: format!("spec_{}_{}", lane_count, prefix_ids.join("+")),
                    patch_ids: prefix_ids.clone(),
                    has_path_conflict: prefix_has_conflict,
                });
            }
        }
        batches
    }

    /// Records the outcome of a patch in the queue:
    /// - If `patch_id` passed and is at the head of its `(repo_id, base_commit)` lane,
    ///   it is promoted to `Merged` and popped along with any contiguous subsequent
    ///   same-lane patches already recorded in `passed_ready`.
    /// - If `patch_id` passed out of order (`!is_lane_head`), it is recorded in `passed_ready`
    ///   until its lane head clears.
    /// - If any patch `patch_id` failed, it is ejected (`Rejected`), and all subsequent
    ///   speculative patches in the same `(repo_id, base_commit)` lane are reset to `Pending`
    ///   and invalidated from `passed_ready` so the next `plan_speculative_batches` re-speculates cleanly.
    pub fn report_outcome(&mut self, patch_id: &str, passed: bool) {
        let Some(pos) = self.queue.iter().position(|p| p.patch_id == patch_id) else {
            return;
        };
        if passed {
            let Some(entry) = self.queue.get(pos) else {
                return;
            };
            let lane_repo = entry.repo_id.clone();
            let lane_base = entry.base_commit.clone();
            let is_lane_head = !self
                .queue
                .iter()
                .take(pos)
                .any(|p| p.repo_id == lane_repo && p.base_commit == lane_base);
            if !is_lane_head {
                self.passed_ready.insert(patch_id.to_string());
                return;
            }
            if let Some(mut done) = self.queue.remove(pos) {
                done.status = QueueItemStatus::Merged;
                push_bounded(&mut self.merged, self.max_history, done.patch_id);
            }
            while let Some((next_pos, next_id)) =
                self.queue.iter().enumerate().find_map(|(idx, item)| {
                    (item.repo_id == lane_repo && item.base_commit == lane_base)
                        .then(|| (idx, item.patch_id.clone()))
                })
            {
                if !self.passed_ready.remove(&next_id) {
                    break;
                }
                if let Some(mut next_done) = self.queue.remove(next_pos) {
                    next_done.status = QueueItemStatus::Merged;
                    push_bounded(&mut self.merged, self.max_history, next_done.patch_id);
                }
            }
        } else if let Some(mut failed) = self.queue.remove(pos) {
            self.passed_ready.remove(&failed.patch_id);
            failed.status = QueueItemStatus::Rejected;
            let lane_repo = failed.repo_id;
            let lane_base = failed.base_commit;
            push_bounded(&mut self.rejected, self.max_history, failed.patch_id);
            for item in self.queue.iter_mut().skip(pos) {
                if item.repo_id == lane_repo && item.base_commit == lane_base {
                    item.status = QueueItemStatus::Pending;
                    self.passed_ready.remove(&item.patch_id);
                }
            }
        }
    }

    pub fn snapshot(&self) -> (Vec<QueuedPatch>, Vec<String>, Vec<String>) {
        (
            self.queue.iter().cloned().collect(),
            self.merged.iter().cloned().collect(),
            self.rejected.iter().cloned().collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_patch(id: &str, paths: &[&str]) -> QueuedPatch {
        mk_patch_scoped("org/repo", "abc", id, paths)
    }

    fn mk_patch_scoped(repo_id: &str, base_commit: &str, id: &str, paths: &[&str]) -> QueuedPatch {
        QueuedPatch {
            patch_id: id.into(),
            repo_id: repo_id.into(),
            base_commit: base_commit.into(),
            touched_paths: paths.iter().map(|s| s.to_string()).collect(),
            unified_diff: String::new(),
            extra_files: vec![],
            status: QueueItemStatus::Pending,
        }
    }

    #[test]
    fn speculates_in_parallel_and_respeculates_on_middle_failure() {
        let mut q = SpeculativeMergeQueue::new();
        assert!(q.enqueue(mk_patch("P1", &["src/a.rs"])));
        assert!(q.enqueue(mk_patch("P2", &["src/b.rs"])));
        assert!(q.enqueue(mk_patch("P3", &["src/c.rs"])));

        let batches = q.plan_speculative_batches(4);
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0].patch_ids, vec!["P1"]);
        assert_eq!(batches[1].patch_ids, vec!["P1", "P2"]);
        assert_eq!(batches[2].patch_ids, vec!["P1", "P2", "P3"]);
        assert!(!batches[2].has_path_conflict);
        let (active_mid, _, _) = q.snapshot();
        assert!(
            active_mid
                .iter()
                .all(|p| p.status == QueueItemStatus::Speculating)
        );
        // Re-planning while already Speculating preserves Speculating state
        let _ = q.plan_speculative_batches(4);
        let (active_still, _, _) = q.snapshot();
        assert_eq!(active_still[0].status, QueueItemStatus::Speculating);

        // P2 fails -> ejected; P1 succeeds -> merged; P3 re-speculated cleanly
        q.report_outcome("P2", false);
        q.report_outcome("P1", true);

        let next_batches = q.plan_speculative_batches(4);
        assert_eq!(next_batches.len(), 1);
        assert_eq!(next_batches[0].patch_ids, vec!["P3"]);

        let (_, merged, rejected) = q.snapshot();
        assert_eq!(merged, vec!["P1"]);
        assert_eq!(rejected, vec!["P2"]);
    }

    #[test]
    fn accumulates_prefix_path_conflicts_dedups_patch_ids_and_isolates_repo_base() {
        let mut q = SpeculativeMergeQueue::new();
        assert!(!q.enqueue(mk_patch("", &["src/a.rs"])));
        assert!(!q.enqueue(mk_patch("   ", &["src/a.rs"])));
        assert!(q.enqueue(mk_patch("P1", &["src/a.rs"])));
        assert!(!q.enqueue(mk_patch("P1", &["src/other.rs"])));
        assert!(q.enqueue(mk_patch("P2", &["src/a.rs"])));
        assert!(q.enqueue(mk_patch("P3", &["src/c.rs"])));

        assert!(q.plan_speculative_batches(0).is_empty());

        let limited = q.plan_speculative_batches(2);
        assert_eq!(limited.len(), 2);
        assert!(!limited[0].has_path_conflict);
        assert!(limited[1].has_path_conflict);
        assert_eq!(q.snapshot().0[2].status, QueueItemStatus::Pending);

        // Full 3-patch prefix: P1 and P2 conflict on src/a.rs, so [P1, P2, P3] MUST keep has_path_conflict = true!
        let batches = q.plan_speculative_batches(4);
        assert_eq!(batches.len(), 3);
        assert!(!batches[0].has_path_conflict);
        assert!(batches[1].has_path_conflict);
        assert!(batches[2].has_path_conflict);

        // Non-head pass in the same lane must NOT pop out of order
        q.report_outcome("P3", true);
        assert!(q.snapshot().1.is_empty());

        // Reject P1 -> P1 cannot be re-enqueued; P1 head merged after P2? No, reject P1, merge P2.
        q.report_outcome("P1", false);
        assert!(!q.enqueue(mk_patch("P1", &["src/a.rs"])));
        q.report_outcome("P2", true);
        assert!(!q.enqueue(mk_patch("P2", &["src/a.rs"])));

        // Multi-repo & multi-base isolation
        let mut multi = SpeculativeMergeQueue::new();
        assert!(multi.enqueue(mk_patch_scoped("repo-a", "c1", "A1", &["src/lib.rs"])));
        assert!(multi.enqueue(mk_patch_scoped("repo-b", "c1", "B1", &["src/lib.rs"])));
        assert!(multi.enqueue(mk_patch_scoped("repo-b", "c1", "B2", &["src/other.rs"])));
        assert!(multi.enqueue(mk_patch_scoped("repo-a", "c1", "A2", &["src/main.rs"])));
        assert!(multi.enqueue(mk_patch_scoped("repo-a", "c2", "A_c2", &["src/lib.rs"])));

        let multi_batches = multi.plan_speculative_batches(4);
        assert_eq!(multi_batches.len(), 5);
        assert_eq!(multi_batches[0].patch_ids, vec!["A1"]);
        assert_eq!(multi_batches[1].patch_ids, vec!["A1", "A2"]);
        assert!(!multi_batches[1].has_path_conflict);
        assert_eq!(multi_batches[2].patch_ids, vec!["B1"]);
        assert!(!multi_batches[2].has_path_conflict);
        assert_eq!(multi_batches[3].patch_ids, vec!["B1", "B2"]);
        assert!(!multi_batches[3].has_path_conflict);
        assert_eq!(multi_batches[4].patch_ids, vec!["A_c2"]);
        assert!(!multi_batches[4].has_path_conflict);

        // B1 is head of (repo-b, c1), so it merges even while A1 is ahead in queue
        multi.report_outcome("B1", true);
        assert_eq!(multi.snapshot().1, vec!["B1"]);

        // Rejecting A1 resets A2 (same lane) to Pending, while B2 (same base_commit c1, diff repo)
        // and A_c2 (same repo, diff base_commit) stay Speculating
        multi.report_outcome("A1", false);
        let (rem, _, rej) = multi.snapshot();
        assert_eq!(rej, vec!["A1"]);
        assert_eq!(rem.len(), 3);
        assert_eq!(rem[0].patch_id, "B2");
        assert_eq!(rem[0].status, QueueItemStatus::Speculating);
        assert_eq!(rem[1].patch_id, "A2");
        assert_eq!(rem[1].status, QueueItemStatus::Pending);
        assert_eq!(rem[2].patch_id, "A_c2");
        assert_eq!(rem[2].status, QueueItemStatus::Speculating);
    }

    #[test]
    fn issue_165_cascades_out_of_order_passes_and_invalidates_passed_ready_on_failure() {
        // 1. Out-of-order passes [P2, P3] hold until lane head P1 passes, then cascade-pop [P1, P2, P3].
        let mut q = SpeculativeMergeQueue::new();
        assert!(q.enqueue(mk_patch("P1", &["src/a.rs"])));
        assert!(q.enqueue(mk_patch("P2", &["src/b.rs"])));
        assert!(q.enqueue(mk_patch("P3", &["src/c.rs"])));
        assert!(q.enqueue(mk_patch("P4", &["src/d.rs"])));
        let _ = q.plan_speculative_batches(4);

        q.report_outcome("P2", true);
        q.report_outcome("P4", true);
        assert!(q.snapshot().1.is_empty());

        // P1 passes -> cascades P2, stops before P3 (not yet passed), so P4 stays queued!
        q.report_outcome("P1", true);
        let (active, merged, rejected) = q.snapshot();
        assert_eq!(merged, vec!["P1", "P2"]);
        assert!(rejected.is_empty());
        let rem_ids: Vec<_> = active.iter().map(|p| p.patch_id.as_str()).collect();
        assert_eq!(rem_ids, vec!["P3", "P4"]);

        // P3 passes -> cascades P3 and P4 cleanly!
        q.report_outcome("P3", true);
        let (active, merged, _) = q.snapshot();
        assert!(active.is_empty());
        assert_eq!(merged, vec!["P1", "P2", "P3", "P4"]);

        // 2. Failure invalidates subsequent passed_ready entries in the same lane.
        let mut q2 = SpeculativeMergeQueue::new();
        assert!(q2.enqueue(mk_patch("Q1", &["src/a.rs"])));
        assert!(q2.enqueue(mk_patch("Q2", &["src/b.rs"])));
        assert!(q2.enqueue(mk_patch("Q3", &["src/c.rs"])));
        let _ = q2.plan_speculative_batches(4);

        q2.report_outcome("Q3", true);
        q2.report_outcome("Q2", false);
        let (rem, merged, rejected) = q2.snapshot();
        assert_eq!(rejected, vec!["Q2"]);
        assert!(merged.is_empty());
        assert_eq!(rem[0].patch_id, "Q1");
        assert_eq!(rem[0].status, QueueItemStatus::Speculating);
        assert_eq!(rem[1].patch_id, "Q3");
        assert_eq!(rem[1].status, QueueItemStatus::Pending);
        assert!(q2.passed_ready.is_empty());

        // Q1 passes -> Q3 must NOT cascade because Q2 failed after Q3 passed!
        q2.report_outcome("Q1", true);
        let (rem, merged, _) = q2.snapshot();
        assert_eq!(merged, vec!["Q1"]);
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].patch_id, "Q3");
        assert_eq!(rem[0].status, QueueItemStatus::Pending);

        // Re-speculate Q3 and report pass -> merges cleanly.
        let _ = q2.plan_speculative_batches(4);
        q2.report_outcome("Q3", true);
        assert!(q2.snapshot().0.is_empty());
        assert_eq!(q2.snapshot().1, vec!["Q1", "Q3"]);

        // 3. Cross-lane interleaving: cascading in lane A never pops lane B head or ready items.
        let mut q3 = SpeculativeMergeQueue::new();
        assert!(q3.enqueue(mk_patch_scoped("repo-b", "c1", "B1", &["src/b1.rs"])));
        assert!(q3.enqueue(mk_patch_scoped("repo-a", "c1", "A1", &["src/a1.rs"])));
        assert!(q3.enqueue(mk_patch_scoped("repo-b", "c1", "B2", &["src/b2.rs"])));
        assert!(q3.enqueue(mk_patch_scoped("repo-a", "c1", "A2", &["src/a2.rs"])));
        let _ = q3.plan_speculative_batches(4);

        q3.report_outcome("A2", true);
        q3.report_outcome("B2", true);
        q3.report_outcome("A1", true);
        let (rem3, merged3, _) = q3.snapshot();
        assert_eq!(merged3, vec!["A1", "A2"]);
        let rem3_ids: Vec<_> = rem3.iter().map(|p| p.patch_id.as_str()).collect();
        assert_eq!(rem3_ids, vec!["B1", "B2"]);

        q3.report_outcome("B1", true);
        assert!(q3.snapshot().0.is_empty());
        assert_eq!(q3.snapshot().1, vec!["A1", "A2", "B1", "B2"]);
        assert!(q3.passed_ready.is_empty());

        // 4. Failing a patch previously recorded in passed_ready clears it from passed_ready.
        let mut q4 = SpeculativeMergeQueue::new();
        assert!(q4.enqueue(mk_patch("R1", &["src/a.rs"])));
        assert!(q4.enqueue(mk_patch("R2", &["src/b.rs"])));
        q4.report_outcome("R2", true);
        assert!(q4.passed_ready.contains("R2"));
        q4.report_outcome("R2", false);
        assert!(q4.passed_ready.is_empty());
    }

    #[test]
    fn issue_204_merge_queue_bounds_merged_and_rejected_history() {
        let def = SpeculativeMergeQueue::default();
        assert_eq!(def.max_history, MAX_MERGE_QUEUE_HISTORY);

        let mut clamped = SpeculativeMergeQueue::with_max_history(0);
        assert_eq!(clamped.max_history, 1);
        assert!(clamped.enqueue(mk_patch("C1", &["src/a.rs"])));
        clamped.report_outcome("C1", true);
        assert!(clamped.enqueue(mk_patch("C2", &["src/b.rs"])));
        clamped.report_outcome("C2", true);
        assert_eq!(clamped.snapshot().1, vec!["C2"]);

        let mut q = SpeculativeMergeQueue::with_max_history(2);
        for id in ["M1", "M2", "M3"] {
            assert!(q.enqueue(mk_patch(id, &["src/m.rs"])));
            q.report_outcome(id, true);
        }
        assert_eq!(q.snapshot().1, vec!["M2", "M3"]);

        // Cascade path also obeys bound.
        assert!(q.enqueue(mk_patch("K1", &["src/k1.rs"])));
        assert!(q.enqueue(mk_patch("K2", &["src/k2.rs"])));
        q.report_outcome("K2", true);
        q.report_outcome("K1", true);
        assert_eq!(q.snapshot().1, vec!["K1", "K2"]);

        for id in ["X1", "X2", "X3"] {
            assert!(q.enqueue(mk_patch(id, &["src/x.rs"])));
            q.report_outcome(id, false);
        }
        assert_eq!(q.snapshot().2, vec!["X2", "X3"]);
    }
}
