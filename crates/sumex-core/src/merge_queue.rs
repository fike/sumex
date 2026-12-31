// SPDX-License-Identifier: Apache-2.0

use crate::patch::FileDelta;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QueueItemStatus {
    Pending,
    Speculating,
    PassedWaitingHead,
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

/// Ordered prefix stack plan for a single queued patch in its `(repo_id, base_commit)` lane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchStackPlan {
    pub batch_id: String,
    pub patches: Vec<QueuedPatch>,
    pub has_path_conflict: bool,
    pub conflicting_paths: Vec<String>,
    pub speculation_epoch: u64,
}

/// Result returned when recording a speculative outcome in [`SpeculativeMergeQueue`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MergeOutcomeReport {
    pub accepted: bool,
    pub status_after: Option<QueueItemStatus>,
    pub promoted_patches: Vec<QueuedPatch>,
    pub ejected_patch_id: Option<String>,
    pub invalidated_patch_ids: Vec<String>,
}

pub const MAX_MERGE_QUEUE_HISTORY: usize = 1024;
pub const DEFAULT_MAX_MERGE_QUEUE_DEPTH: usize = 256;

/// Reason [`SpeculativeMergeQueue::try_enqueue`] rejected a patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeQueueEnqueueError {
    InvalidPatchId,
    DuplicatePatchId,
    QueueFull { max_depth: usize },
}

/// Optimistic Concurrency Control (OCC) Speculative Merge Queue.
/// Scales merge throughput from O(N * T) toward O(T + log N) by speculating
/// `[P1]`, `[P1+P2]`, `[P1+P2+P3]` in parallel and bisecting/re-speculating only on failure.
#[derive(Debug)]
pub struct SpeculativeMergeQueue {
    queue: VecDeque<QueuedPatch>,
    merged: VecDeque<String>,
    rejected: VecDeque<String>,
    passed_ready: HashSet<String>,
    epochs: HashMap<String, u64>,
    promoting_lanes: HashMap<(String, String), usize>,
    next_epoch: u64,
    max_history: usize,
    max_queue_depth: usize,
}

impl Default for SpeculativeMergeQueue {
    fn default() -> Self {
        Self::with_limits(MAX_MERGE_QUEUE_HISTORY, DEFAULT_MAX_MERGE_QUEUE_DEPTH)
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
        Self::with_limits(max_history, DEFAULT_MAX_MERGE_QUEUE_DEPTH)
    }

    pub fn with_limits(max_history: usize, max_queue_depth: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            merged: VecDeque::new(),
            rejected: VecDeque::new(),
            passed_ready: HashSet::new(),
            epochs: HashMap::new(),
            promoting_lanes: HashMap::new(),
            next_epoch: 0,
            max_history: max_history.max(1),
            max_queue_depth: max_queue_depth.max(1),
        }
    }

    pub fn max_queue_depth(&self) -> usize {
        self.max_queue_depth
    }

    pub fn set_max_queue_depth(&mut self, max_queue_depth: usize) {
        self.max_queue_depth = max_queue_depth.max(1);
    }

    /// Enqueues a patch if its `patch_id` is non-empty, not already active/merged/rejected,
    /// and the active queue depth is below `max_queue_depth`.
    pub fn try_enqueue(&mut self, mut patch: QueuedPatch) -> Result<(), MergeQueueEnqueueError> {
        if patch.patch_id.trim().is_empty() {
            return Err(MergeQueueEnqueueError::InvalidPatchId);
        }
        if self.queue.iter().any(|p| p.patch_id == patch.patch_id)
            || self.merged.contains(&patch.patch_id)
            || self.rejected.contains(&patch.patch_id)
        {
            return Err(MergeQueueEnqueueError::DuplicatePatchId);
        }
        if self.queue.len() >= self.max_queue_depth {
            return Err(MergeQueueEnqueueError::QueueFull {
                max_depth: self.max_queue_depth,
            });
        }
        patch.status = QueueItemStatus::Pending;
        self.queue.push_back(patch);
        Ok(())
    }

    /// Enqueues a patch if its `patch_id` is non-empty and not already active, merged, or rejected.
    pub fn enqueue(&mut self, patch: QueuedPatch) -> bool {
        self.try_enqueue(patch).is_ok()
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
                    self.next_epoch = self.next_epoch.saturating_add(1);
                    self.epochs.insert(item.patch_id.clone(), self.next_epoch);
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

    /// Returns the current speculation epoch assigned to `patch_id`, if actively speculating.
    pub fn speculation_epoch(&self, patch_id: &str) -> Option<u64> {
        self.epochs.get(patch_id).copied()
    }

    /// Marks `(repo_id, base_commit)` as actively executing external promotion/merge so
    /// new speculative batches cannot omit the popped lane head.
    pub fn begin_lane_promotion(&mut self, repo_id: &str, base_commit: &str) {
        *self
            .promoting_lanes
            .entry((repo_id.to_string(), base_commit.to_string()))
            .or_insert(0) += 1;
    }

    /// Releases one promotion barrier for `(repo_id, base_commit)`.
    pub fn end_lane_promotion(&mut self, repo_id: &str, base_commit: &str) {
        let key = (repo_id.to_string(), base_commit.to_string());
        if let Some(count) = self.promoting_lanes.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.promoting_lanes.remove(&key);
            }
        }
    }

    /// Returns `true` while `(repo_id, base_commit)` has an in-flight lane promotion.
    pub fn is_lane_promoting(&self, repo_id: &str, base_commit: &str) -> bool {
        self.promoting_lanes
            .contains_key(&(repo_id.to_string(), base_commit.to_string()))
    }

    /// Returns the current queue status for `patch_id`, if still present in the queue.
    pub fn item_status(&self, patch_id: &str) -> Option<QueueItemStatus> {
        self.queue
            .iter()
            .find(|p| p.patch_id == patch_id)
            .map(|p| p.status.clone())
    }

    /// Returns the ordered prefix stack `[P1..Pk]` ending at `patch_id` within its
    /// `(repo_id, base_commit)` lane, or `None` if absent or beyond `max_depth`.
    pub fn patch_stack_for(&self, patch_id: &str, max_depth: usize) -> Option<PatchStackPlan> {
        if max_depth == 0 {
            return None;
        }
        let target = self.queue.iter().find(|p| p.patch_id == patch_id)?;
        let lane_repo = &target.repo_id;
        let lane_base = &target.base_commit;

        let mut patches = Vec::new();
        let mut ids = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut conflicts: BTreeSet<String> = BTreeSet::new();

        for item in &self.queue {
            if &item.repo_id != lane_repo || &item.base_commit != lane_base {
                continue;
            }
            for p in &item.touched_paths {
                if seen_paths.contains(p) {
                    conflicts.insert(p.clone());
                }
            }
            for p in &item.touched_paths {
                seen_paths.insert(p.clone());
            }
            ids.push(item.patch_id.clone());
            patches.push(item.clone());
            if item.patch_id == patch_id {
                break;
            }
            if patches.len() >= max_depth {
                return None;
            }
        }
        let conflicting_paths: Vec<String> = conflicts.into_iter().collect();
        let has_path_conflict = !conflicting_paths.is_empty();
        let speculation_epoch = self.epochs.get(patch_id).copied().unwrap_or(0);
        Some(PatchStackPlan {
            batch_id: format!("spec_{}_{}", patches.len(), ids.join("+")),
            patches,
            has_path_conflict,
            conflicting_paths,
            speculation_epoch,
        })
    }

    /// Records the outcome of a patch in the queue:
    /// - Passing outcomes require `status == QueueItemStatus::Speculating`.
    /// - If `patch_id` passed and is at the head of its `(repo_id, base_commit)` lane,
    ///   it is promoted to `Merged` and popped along with any contiguous subsequent
    ///   same-lane patches already recorded as `PassedWaitingHead`.
    /// - If `patch_id` passed out of order (`!is_lane_head`), it transitions to
    ///   `PassedWaitingHead` until its lane head clears.
    /// - If any patch `patch_id` failed, it is ejected (`Rejected`), and all subsequent
    ///   same-lane patches are reset to `Pending` with cleared epochs and invalidated from
    ///   `passed_ready` so the next `plan_speculative_batches` re-speculates cleanly.
    pub fn report_outcome(&mut self, patch_id: &str, passed: bool) {
        let _ = self.report_outcome_for_epoch(patch_id, None, passed);
    }

    /// Epoch-checked variant of [`Self::report_outcome`] returning a structured promotion/invalidation report.
    pub fn report_outcome_for_epoch(
        &mut self,
        patch_id: &str,
        expected_epoch: Option<u64>,
        passed: bool,
    ) -> MergeOutcomeReport {
        let Some(pos) = self.queue.iter().position(|p| p.patch_id == patch_id) else {
            return MergeOutcomeReport::default();
        };
        if expected_epoch.is_some_and(|exp| self.epochs.get(patch_id).copied() != Some(exp)) {
            return MergeOutcomeReport::default();
        }
        if passed {
            let Some(entry) = self.queue.get(pos) else {
                return MergeOutcomeReport::default();
            };
            if entry.status != QueueItemStatus::Speculating {
                return MergeOutcomeReport::default();
            }
            let lane_repo = entry.repo_id.clone();
            let lane_base = entry.base_commit.clone();
            let is_lane_head = !self
                .queue
                .iter()
                .take(pos)
                .any(|p| p.repo_id == lane_repo && p.base_commit == lane_base);
            if !is_lane_head {
                if let Some(item) = self.queue.get_mut(pos) {
                    item.status = QueueItemStatus::PassedWaitingHead;
                }
                self.passed_ready.insert(patch_id.to_string());
                return MergeOutcomeReport {
                    accepted: true,
                    status_after: Some(QueueItemStatus::PassedWaitingHead),
                    ..MergeOutcomeReport::default()
                };
            }
            if self.is_lane_promoting(&lane_repo, &lane_base) {
                return MergeOutcomeReport::default();
            }
            let mut promoted_patches = Vec::new();
            if let Some(mut done) = self.queue.remove(pos) {
                done.status = QueueItemStatus::Merged;
                self.passed_ready.remove(&done.patch_id);
                self.epochs.remove(&done.patch_id);
                push_bounded(&mut self.merged, self.max_history, done.patch_id.clone());
                promoted_patches.push(done);
            }
            while let Some((next_pos, next_id, next_ready)) =
                self.queue.iter().enumerate().find_map(|(idx, item)| {
                    (item.repo_id == lane_repo && item.base_commit == lane_base).then(|| {
                        (
                            idx,
                            item.patch_id.clone(),
                            item.status == QueueItemStatus::PassedWaitingHead,
                        )
                    })
                })
            {
                if !next_ready {
                    break;
                }
                self.passed_ready.remove(&next_id);
                self.epochs.remove(&next_id);
                if let Some(mut next_done) = self.queue.remove(next_pos) {
                    next_done.status = QueueItemStatus::Merged;
                    push_bounded(
                        &mut self.merged,
                        self.max_history,
                        next_done.patch_id.clone(),
                    );
                    promoted_patches.push(next_done);
                }
            }
            MergeOutcomeReport {
                accepted: true,
                status_after: Some(QueueItemStatus::Merged),
                promoted_patches,
                ..MergeOutcomeReport::default()
            }
        } else if let Some(mut failed) = self.queue.remove(pos) {
            self.passed_ready.remove(&failed.patch_id);
            self.epochs.remove(&failed.patch_id);
            failed.status = QueueItemStatus::Rejected;
            let ejected_id = failed.patch_id;
            let lane_repo = failed.repo_id;
            let lane_base = failed.base_commit;
            push_bounded(&mut self.rejected, self.max_history, ejected_id.clone());
            let mut invalidated_patch_ids = Vec::new();
            for item in self.queue.iter_mut().skip(pos) {
                if item.repo_id == lane_repo && item.base_commit == lane_base {
                    item.status = QueueItemStatus::Pending;
                    self.passed_ready.remove(&item.patch_id);
                    self.epochs.remove(&item.patch_id);
                    invalidated_patch_ids.push(item.patch_id.clone());
                }
            }
            MergeOutcomeReport {
                accepted: true,
                status_after: Some(QueueItemStatus::Rejected),
                promoted_patches: Vec::new(),
                ejected_patch_id: Some(ejected_id),
                invalidated_patch_ids,
            }
        } else {
            MergeOutcomeReport::default()
        }
    }

    /// Demotes promoted patches whose external auto-merge did not succeed (moving them from
    /// `merged` to `rejected`) and invalidates all remaining active entries in `(repo_id, base_commit)`
    /// so in-flight downstream speculations re-evaluate against the real unmerged base.
    pub fn demote_unmerged_and_invalidate_lane(
        &mut self,
        repo_id: &str,
        base_commit: &str,
        unmerged_patch_ids: &[String],
    ) -> Vec<String> {
        for id in unmerged_patch_ids {
            self.merged.retain(|m| m != id);
            if !self.rejected.contains(id) {
                push_bounded(&mut self.rejected, self.max_history, id.clone());
            }
        }
        let mut invalidated = Vec::new();
        for item in &mut self.queue {
            if item.repo_id == repo_id && item.base_commit == base_commit {
                item.status = QueueItemStatus::Pending;
                self.passed_ready.remove(&item.patch_id);
                self.epochs.remove(&item.patch_id);
                invalidated.push(item.patch_id.clone());
            }
        }
        invalidated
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

        // 4. Failing a patch previously recorded as PassedWaitingHead clears it from passed_ready.
        let mut q4 = SpeculativeMergeQueue::new();
        assert!(q4.enqueue(mk_patch("R1", &["src/a.rs"])));
        assert!(q4.enqueue(mk_patch("R2", &["src/b.rs"])));
        let _ = q4.plan_speculative_batches(4);
        q4.report_outcome("R2", true);
        assert!(q4.passed_ready.contains("R2"));
        assert_eq!(
            q4.snapshot().0[1].status,
            QueueItemStatus::PassedWaitingHead
        );
        q4.report_outcome("R2", false);
        assert!(q4.passed_ready.is_empty());
        assert!(q4.speculation_epoch("R2").is_none());
    }

    #[test]
    fn issue_204_merge_queue_bounds_merged_and_rejected_history() {
        let def = SpeculativeMergeQueue::default();
        assert_eq!(def.max_history, MAX_MERGE_QUEUE_HISTORY);

        let mut clamped = SpeculativeMergeQueue::with_max_history(0);
        assert_eq!(clamped.max_history, 1);
        assert!(clamped.enqueue(mk_patch("C1", &["src/a.rs"])));
        let _ = clamped.plan_speculative_batches(4);
        clamped.report_outcome("C1", true);
        assert!(clamped.enqueue(mk_patch("C2", &["src/b.rs"])));
        let _ = clamped.plan_speculative_batches(4);
        clamped.report_outcome("C2", true);
        assert_eq!(clamped.snapshot().1, vec!["C2"]);

        let mut q = SpeculativeMergeQueue::with_max_history(2);
        for id in ["M1", "M2", "M3"] {
            assert!(q.enqueue(mk_patch(id, &["src/m.rs"])));
            let _ = q.plan_speculative_batches(4);
            q.report_outcome(id, true);
        }
        assert_eq!(q.snapshot().1, vec!["M2", "M3"]);

        // Cascade path also obeys bound.
        assert!(q.enqueue(mk_patch("K1", &["src/k1.rs"])));
        assert!(q.enqueue(mk_patch("K2", &["src/k2.rs"])));
        let _ = q.plan_speculative_batches(4);
        q.report_outcome("K2", true);
        q.report_outcome("K1", true);
        assert_eq!(q.snapshot().1, vec!["K1", "K2"]);

        for id in ["X1", "X2", "X3"] {
            assert!(q.enqueue(mk_patch(id, &["src/x.rs"])));
            q.report_outcome(id, false);
        }
        assert_eq!(q.snapshot().2, vec!["X2", "X3"]);
    }

    #[test]
    fn issue_67_guards_speculating_state_epochs_and_stack_plans() {
        let mut q = SpeculativeMergeQueue::new();
        assert!(q.enqueue(mk_patch("P1", &["src/a.rs"])));
        assert!(q.enqueue(mk_patch_scoped("other/repo", "abc", "O1", &["src/a.rs"])));
        assert!(q.enqueue(mk_patch("P2", &["src/b.rs"])));
        assert!(q.enqueue(mk_patch("P3", &["src/a.rs", "src/c.rs"])));

        // Pending guard: report_outcome(..., true) must be rejected before planning.
        let premature = q.report_outcome_for_epoch("P1", None, true);
        assert!(!premature.accepted);
        assert_eq!(q.snapshot().0[0].status, QueueItemStatus::Pending);
        assert!(q.speculation_epoch("P1").is_none());

        // Missing patch and zero depth return default / None.
        assert!(!q.report_outcome_for_epoch("MISSING", None, true).accepted);
        assert!(q.patch_stack_for("P1", 0).is_none());
        assert!(q.patch_stack_for("MISSING", 4).is_none());

        // Plan up to depth 2 per lane; P3 is beyond max_depth and remains Pending.
        let _ = q.plan_speculative_batches(2);
        let e1 = q.speculation_epoch("P1").expect("P1 epoch");
        let e2 = q.speculation_epoch("P2").expect("P2 epoch");
        assert_ne!(e1, e2);
        assert!(q.speculation_epoch("P3").is_none());
        assert!(q.patch_stack_for("P3", 2).is_none());

        let stack_p2 = q.patch_stack_for("P2", 2).expect("P2 stack plan");
        assert_eq!(stack_p2.batch_id, "spec_2_P1+P2");
        assert_eq!(stack_p2.speculation_epoch, e2);
        assert!(!stack_p2.has_path_conflict);
        assert!(stack_p2.conflicting_paths.is_empty());
        assert_eq!(
            stack_p2
                .patches
                .iter()
                .map(|p| p.patch_id.as_str())
                .collect::<Vec<_>>(),
            vec!["P1", "P2"]
        );

        let stack_p3 = q.patch_stack_for("P3", 3).expect("P3 stack plan");
        assert_eq!(stack_p3.batch_id, "spec_3_P1+P2+P3");
        assert!(stack_p3.has_path_conflict);
        assert_eq!(stack_p3.conflicting_paths, vec!["src/a.rs"]);
        assert_eq!(stack_p3.speculation_epoch, 0);

        // Stale epoch is rejected on both pass and fail.
        assert!(
            !q.report_outcome_for_epoch("P1", Some(e1 + 99), true)
                .accepted
        );
        assert!(
            !q.report_outcome_for_epoch("P1", Some(e1 + 99), false)
                .accepted
        );

        // Out-of-order pass transitions P2 to PassedWaitingHead and rejects duplicate pass.
        let p2_report = q.report_outcome_for_epoch("P2", Some(e2), true);
        assert!(p2_report.accepted);
        assert_eq!(
            p2_report.status_after,
            Some(QueueItemStatus::PassedWaitingHead)
        );
        assert!(p2_report.promoted_patches.is_empty());
        assert_eq!(q.snapshot().0[2].status, QueueItemStatus::PassedWaitingHead);
        assert!(!q.report_outcome_for_epoch("P2", Some(e2), true).accepted);

        // Re-planning preserves PassedWaitingHead status and epoch.
        let _ = q.plan_speculative_batches(3);
        let e3 = q.speculation_epoch("P3").expect("P3 epoch");
        assert_eq!(q.speculation_epoch("P2"), Some(e2));
        assert_eq!(q.snapshot().0[2].status, QueueItemStatus::PassedWaitingHead);

        // Failure at P1 ejects P1 and invalidates P2 and P3 (clearing epochs and PassedWaitingHead).
        let p1_fail = q.report_outcome_for_epoch("P1", Some(e1), false);
        assert!(p1_fail.accepted);
        assert_eq!(p1_fail.status_after, Some(QueueItemStatus::Rejected));
        assert_eq!(p1_fail.ejected_patch_id.as_deref(), Some("P1"));
        assert_eq!(p1_fail.invalidated_patch_ids, vec!["P2", "P3"]);
        assert!(q.speculation_epoch("P1").is_none());
        assert!(q.speculation_epoch("P2").is_none());
        assert!(q.speculation_epoch("P3").is_none());
        assert_eq!(q.snapshot().0[1].status, QueueItemStatus::Pending);
        assert_eq!(q.snapshot().0[2].status, QueueItemStatus::Pending);

        // Re-plan assigns fresh epochs strictly greater than previous ones; stale e2/e3 rejected.
        let _ = q.plan_speculative_batches(4);
        let e2_new = q.speculation_epoch("P2").expect("new P2 epoch");
        let e3_new = q.speculation_epoch("P3").expect("new P3 epoch");
        assert!(e2_new > e3);
        assert!(e3_new > e2_new);
        assert!(!q.report_outcome_for_epoch("P2", Some(e2), true).accepted);
        assert!(!q.report_outcome_for_epoch("P3", Some(e3), true).accepted);

        // Out-of-order P3 then head P2 cascades [P2, P3] cleanly in order.
        let p3_wait = q.report_outcome_for_epoch("P3", Some(e3_new), true);
        assert_eq!(
            p3_wait.status_after,
            Some(QueueItemStatus::PassedWaitingHead)
        );
        let p2_merge = q.report_outcome_for_epoch("P2", Some(e2_new), true);
        assert!(p2_merge.accepted);
        assert_eq!(p2_merge.status_after, Some(QueueItemStatus::Merged));
        assert_eq!(
            p2_merge
                .promoted_patches
                .iter()
                .map(|p| p.patch_id.as_str())
                .collect::<Vec<_>>(),
            vec!["P2", "P3"]
        );
        assert!(q.speculation_epoch("P2").is_none());
        assert!(q.speculation_epoch("P3").is_none());
        assert_eq!(q.snapshot().0.len(), 1);
        assert_eq!(q.snapshot().0[0].patch_id, "O1");
    }

    #[test]
    fn demote_unmerged_and_invalidate_lane_moves_to_rejected_and_resets_same_lane() {
        let mut q = SpeculativeMergeQueue::new();
        assert!(q.enqueue(mk_patch_scoped("org/a", "base1", "P1", &["a.rs"])));
        assert!(q.enqueue(mk_patch_scoped("org/a", "base1", "P2", &["b.rs"])));
        assert!(q.enqueue(mk_patch_scoped("org/a", "base1", "P3", &["c.rs"])));
        assert!(q.enqueue(mk_patch_scoped("org/b", "base2", "K1", &["k.rs"])));
        assert!(q.enqueue(mk_patch_scoped("org/b", "base2", "O1", &["z.rs"])));
        assert!(q.enqueue(mk_patch_scoped("org/a", "base2", "B2", &["m.rs"])));
        assert!(q.enqueue(mk_patch_scoped("org/b", "base1", "R2", &["n.rs"])));

        let _ = q.plan_speculative_batches(4);
        let e1 = q.speculation_epoch("P1").unwrap();
        let e2 = q.speculation_epoch("P2").unwrap();
        let e3 = q.speculation_epoch("P3").unwrap();
        let ek = q.speculation_epoch("K1").unwrap();
        let eo = q.speculation_epoch("O1").unwrap();
        let eb2 = q.speculation_epoch("B2").unwrap();
        let er2 = q.speculation_epoch("R2").unwrap();

        // K1 merges cleanly in another lane and must stay in `merged`.
        assert_eq!(
            q.report_outcome_for_epoch("K1", Some(ek), true)
                .status_after,
            Some(QueueItemStatus::Merged)
        );
        // P2 passed out of order, P1 promotes head.
        assert_eq!(
            q.report_outcome_for_epoch("P2", Some(e2), true)
                .status_after,
            Some(QueueItemStatus::PassedWaitingHead)
        );
        let r1 = q.report_outcome_for_epoch("P1", Some(e1), true);
        assert_eq!(r1.status_after, Some(QueueItemStatus::Merged));
        assert_eq!(q.snapshot().1, vec!["K1", "P1", "P2"]);

        // External merge failed on P1 (and skipped P2); P3 must reset while other lanes stay untouched.
        let invalidated = q.demote_unmerged_and_invalidate_lane(
            "org/a",
            "base1",
            &["P1".to_string(), "P2".to_string(), "P1".to_string()],
        );
        assert_eq!(invalidated, vec!["P3"]);
        let (active, merged, rejected) = q.snapshot();
        assert_eq!(merged, vec!["K1"]);
        assert_eq!(rejected, vec!["P1", "P2"]);
        let p3 = active.iter().find(|p| p.patch_id == "P3").unwrap();
        assert_eq!(p3.status, QueueItemStatus::Pending);
        assert!(q.speculation_epoch("P3").is_none());
        let _ = e3;
        for (id, expected_epoch) in [("O1", eo), ("B2", eb2), ("R2", er2)] {
            let entry = active.iter().find(|p| p.patch_id == id).unwrap();
            assert_eq!(entry.status, QueueItemStatus::Speculating);
            assert_eq!(q.speculation_epoch(id), Some(expected_epoch));
        }
    }

    #[test]
    fn pr_r1_item_status_tracks_lifecycle_and_returns_none_after_exit() {
        let mut q = SpeculativeMergeQueue::new();
        assert_eq!(q.item_status("missing"), None);
        assert!(q.enqueue(mk_patch("P1", &["a.rs"])));
        assert!(q.enqueue(mk_patch("P2", &["b.rs"])));
        assert_eq!(q.item_status("P1"), Some(QueueItemStatus::Pending));
        assert_eq!(q.item_status("P2"), Some(QueueItemStatus::Pending));

        let _ = q.plan_speculative_batches(2);
        let e1 = q.speculation_epoch("P1").unwrap();
        let e2 = q.speculation_epoch("P2").unwrap();
        assert_eq!(q.item_status("P1"), Some(QueueItemStatus::Speculating));
        assert_eq!(q.item_status("P2"), Some(QueueItemStatus::Speculating));

        let _ = q.report_outcome_for_epoch("P2", Some(e2), true);
        assert_eq!(
            q.item_status("P2"),
            Some(QueueItemStatus::PassedWaitingHead)
        );
        let _ = q.report_outcome_for_epoch("P1", Some(e1), true);
        assert_eq!(q.item_status("P1"), None);
        assert_eq!(q.item_status("P2"), None);
    }

    #[test]
    fn issue_352_lane_promotion_barrier_tracks_nested_and_unknown_lanes() {
        let mut q = SpeculativeMergeQueue::new();
        assert!(!q.is_lane_promoting("org/repo", "base1"));
        q.end_lane_promotion("org/repo", "base1");
        assert!(!q.is_lane_promoting("org/repo", "base1"));

        q.begin_lane_promotion("org/repo", "base1");
        assert!(q.is_lane_promoting("org/repo", "base1"));
        assert!(!q.is_lane_promoting("org/repo", "base2"));

        q.begin_lane_promotion("org/repo", "base1");
        q.end_lane_promotion("org/repo", "base1");
        assert!(q.is_lane_promoting("org/repo", "base1"));

        q.end_lane_promotion("org/repo", "base1");
        assert!(!q.is_lane_promoting("org/repo", "base1"));

        q.end_lane_promotion("org/repo", "base1");
        assert!(!q.is_lane_promoting("org/repo", "base1"));
    }

    #[test]
    fn issue_425_report_outcome_blocks_head_promotion_while_lane_promoting() {
        let mut q = SpeculativeMergeQueue::new();
        q.enqueue(mk_patch_scoped("org/repo", "base1", "P1", &["a.rs"]));
        q.enqueue(mk_patch_scoped("org/repo", "base1", "P2", &["b.rs"]));
        q.enqueue(mk_patch_scoped("org/repo", "base1", "P3", &["c.rs"]));
        let _ = q.plan_speculative_batches(3);
        let e1 = q.speculation_epoch("P1").unwrap();
        let e2 = q.speculation_epoch("P2").unwrap();
        let e3 = q.speculation_epoch("P3").unwrap();

        assert!(q.report_outcome_for_epoch("P1", Some(e1), true).accepted);
        q.begin_lane_promotion("org/repo", "base1");

        // New lane head P2 cannot promote while P1's external promotion barrier is held.
        let blocked = q.report_outcome_for_epoch("P2", Some(e2), true);
        assert!(!blocked.accepted);
        assert_eq!(q.item_status("P2"), Some(QueueItemStatus::Speculating));

        // Non-head P3 can still transition to PassedWaitingHead.
        let waiting = q.report_outcome_for_epoch("P3", Some(e3), true);
        assert!(waiting.accepted);
        assert_eq!(
            q.item_status("P3"),
            Some(QueueItemStatus::PassedWaitingHead)
        );

        // Once the barrier is released, P2 promotes together with P3.
        q.end_lane_promotion("org/repo", "base1");
        let promoted = q.report_outcome_for_epoch("P2", Some(e2), true);
        assert!(promoted.accepted);
        assert_eq!(promoted.status_after, Some(QueueItemStatus::Merged));
        let ids: Vec<&str> = promoted
            .promoted_patches
            .iter()
            .map(|p| p.patch_id.as_str())
            .collect();
        assert_eq!(ids, vec!["P2", "P3"]);
    }

    #[test]
    fn issue_451_merge_queue_enforces_max_queue_depth_cap() {
        let def = SpeculativeMergeQueue::default();
        assert_eq!(def.max_history, MAX_MERGE_QUEUE_HISTORY);
        assert_eq!(def.max_queue_depth(), DEFAULT_MAX_MERGE_QUEUE_DEPTH);

        let mut clamped = SpeculativeMergeQueue::with_limits(0, 0);
        assert_eq!(clamped.max_history, 1);
        assert_eq!(clamped.max_queue_depth(), 1);
        clamped.set_max_queue_depth(0);
        assert_eq!(clamped.max_queue_depth(), 1);

        let mut q = SpeculativeMergeQueue::with_limits(5, 2);
        assert_eq!(q.max_history, 5);
        assert_eq!(q.max_queue_depth(), 2);

        assert_eq!(q.try_enqueue(mk_patch("P1", &["src/a.rs"])), Ok(()));
        assert!(q.enqueue(mk_patch("P2", &["src/b.rs"])));
        assert_eq!(q.snapshot().0.len(), 2);
        assert_eq!(q.item_status("P2"), Some(QueueItemStatus::Pending));

        // Invalid and duplicate checks take precedence over QueueFull even at capacity.
        assert_eq!(
            q.try_enqueue(mk_patch("", &["src/x.rs"])),
            Err(MergeQueueEnqueueError::InvalidPatchId)
        );
        assert_eq!(
            q.try_enqueue(mk_patch("   ", &["src/x.rs"])),
            Err(MergeQueueEnqueueError::InvalidPatchId)
        );
        assert_eq!(
            q.try_enqueue(mk_patch("P1", &["src/x.rs"])),
            Err(MergeQueueEnqueueError::DuplicatePatchId)
        );
        assert_eq!(
            q.try_enqueue(mk_patch("P3", &["src/c.rs"])),
            Err(MergeQueueEnqueueError::QueueFull { max_depth: 2 })
        );
        assert!(!q.enqueue(mk_patch("P3", &["src/c.rs"])));
        assert_eq!(q.snapshot().0.len(), 2);

        // Lowering max_queue_depth below current queue.len() also rejects new entries (`>=`, not `==`).
        q.set_max_queue_depth(1);
        assert_eq!(q.max_queue_depth(), 1);
        assert_eq!(
            q.try_enqueue(mk_patch("P3", &["src/c.rs"])),
            Err(MergeQueueEnqueueError::QueueFull { max_depth: 1 })
        );

        // Restore limit to 2; popping P1 frees a slot for P3 while merged P1 remains DuplicatePatchId.
        q.set_max_queue_depth(2);
        let _ = q.plan_speculative_batches(2);
        q.report_outcome("P1", true);
        assert_eq!(q.snapshot().0.len(), 1);
        assert_eq!(q.try_enqueue(mk_patch("P3", &["src/c.rs"])), Ok(()));
        assert_eq!(q.snapshot().0.len(), 2);
        assert_eq!(
            q.try_enqueue(mk_patch("P1", &["src/a.rs"])),
            Err(MergeQueueEnqueueError::DuplicatePatchId)
        );
        assert_eq!(
            q.try_enqueue(mk_patch("P4", &["src/d.rs"])),
            Err(MergeQueueEnqueueError::QueueFull { max_depth: 2 })
        );

        // Rejecting P2 frees a slot for P4 while rejected P2 remains DuplicatePatchId even at capacity.
        q.report_outcome("P2", false);
        assert!(q.enqueue(mk_patch("P4", &["src/d.rs"])));
        assert_eq!(
            q.try_enqueue(mk_patch("P2", &["src/b.rs"])),
            Err(MergeQueueEnqueueError::DuplicatePatchId)
        );
        assert_eq!(
            q.try_enqueue(mk_patch("P5", &["src/e.rs"])),
            Err(MergeQueueEnqueueError::QueueFull { max_depth: 2 })
        );
    }
}
