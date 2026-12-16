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

/// Optimistic Concurrency Control (OCC) Speculative Merge Queue.
/// Scales merge throughput from O(N * T) toward O(T + log N) by speculating
/// `[P1]`, `[P1+P2]`, `[P1+P2+P3]` in parallel and bisecting/re-speculating only on failure.
#[derive(Debug, Default)]
pub struct SpeculativeMergeQueue {
    queue: VecDeque<QueuedPatch>,
    merged: Vec<String>,
    rejected: Vec<String>,
}

impl SpeculativeMergeQueue {
    pub fn new() -> Self {
        Self::default()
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
    /// - If the patch `patch_id` passed and is at the head of its `(repo_id, base_commit)` lane,
    ///   it is promoted to `Merged` and popped.
    /// - If any patch `patch_id` failed, it is ejected (`Rejected`), and all subsequent
    ///   speculative patches in the same `(repo_id, base_commit)` lane are reset to `Pending`
    ///   so the next `plan_speculative_batches` immediately re-speculates cleanly.
    pub fn report_outcome(&mut self, patch_id: &str, passed: bool) {
        let Some(pos) = self.queue.iter().position(|p| p.patch_id == patch_id) else {
            return;
        };
        if passed {
            let Some(entry) = self.queue.get(pos) else {
                return;
            };
            let lane_repo = &entry.repo_id;
            let lane_base = &entry.base_commit;
            let is_lane_head = !self
                .queue
                .iter()
                .take(pos)
                .any(|p| p.repo_id == *lane_repo && p.base_commit == *lane_base);
            if is_lane_head && let Some(mut done) = self.queue.remove(pos) {
                done.status = QueueItemStatus::Merged;
                self.merged.push(done.patch_id);
            }
        } else if let Some(mut failed) = self.queue.remove(pos) {
            failed.status = QueueItemStatus::Rejected;
            let lane_repo = failed.repo_id;
            let lane_base = failed.base_commit;
            self.rejected.push(failed.patch_id);
            for item in self.queue.iter_mut().skip(pos) {
                if item.repo_id == lane_repo && item.base_commit == lane_base {
                    item.status = QueueItemStatus::Pending;
                }
            }
        }
    }

    pub fn snapshot(&self) -> (Vec<QueuedPatch>, Vec<String>, Vec<String>) {
        (
            self.queue.iter().cloned().collect(),
            self.merged.clone(),
            self.rejected.clone(),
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
}
