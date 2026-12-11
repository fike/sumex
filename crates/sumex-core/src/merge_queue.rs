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

    pub fn enqueue(&mut self, mut patch: QueuedPatch) {
        patch.status = QueueItemStatus::Pending;
        self.queue.push_back(patch);
    }

    /// Generates speculative prefix batches `[P1]`, `[P1, P2]`, ..., `[P1..Pk]` up to `max_depth`
    /// so the runner can evaluate them concurrently in separate virtual trees.
    pub fn plan_speculative_batches(&mut self, max_depth: usize) -> Vec<SpeculativeBatch> {
        let mut batches = Vec::new();
        let mut prefix_ids = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();

        for (idx, item) in self.queue.iter_mut().take(max_depth).enumerate() {
            if item.status == QueueItemStatus::Pending {
                item.status = QueueItemStatus::Speculating;
            }
            let conflict = item.touched_paths.iter().any(|p| seen_paths.contains(p));
            for p in &item.touched_paths {
                seen_paths.insert(p.clone());
            }
            prefix_ids.push(item.patch_id.clone());
            batches.push(SpeculativeBatch {
                batch_id: format!("spec_{}_{}", idx + 1, prefix_ids.join("+")),
                patch_ids: prefix_ids.clone(),
                has_path_conflict: conflict,
            });
        }
        batches
    }

    /// Records the outcome of a patch in the queue:
    /// - If the head patch `patch_id` passed, it is promoted to `Merged` and popped.
    /// - If any patch `patch_id` failed, it is ejected (`Rejected`), and all subsequent
    ///   speculative patches are reset to `Pending` so the next `plan_speculative_batches`
    ///   immediately re-speculates `[P1 + P3 + ...]` without blocking the queue.
    pub fn report_outcome(&mut self, patch_id: &str, passed: bool) {
        if passed {
            if let Some(mut done) = self.queue.pop_front_if(|front| front.patch_id == patch_id) {
                done.status = QueueItemStatus::Merged;
                self.merged.push(done.patch_id);
            }
        } else {
            if let Some(pos) = self.queue.iter().position(|p| p.patch_id == patch_id) {
                let mut failed = self.queue.remove(pos).unwrap();
                failed.status = QueueItemStatus::Rejected;
                self.rejected.push(failed.patch_id);
                // Reset downstream patches so they re-speculate cleanly without the failed patch
                for item in self.queue.iter_mut().skip(pos) {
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
        QueuedPatch {
            patch_id: id.into(),
            base_commit: "abc".into(),
            touched_paths: paths.iter().map(|s| s.to_string()).collect(),
            unified_diff: String::new(),
            extra_files: vec![],
            status: QueueItemStatus::Pending,
        }
    }

    #[test]
    fn speculates_in_parallel_and_respeculates_on_middle_failure() {
        let mut q = SpeculativeMergeQueue::new();
        q.enqueue(mk_patch("P1", &["src/a.rs"]));
        q.enqueue(mk_patch("P2", &["src/b.rs"]));
        q.enqueue(mk_patch("P3", &["src/c.rs"]));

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
}
