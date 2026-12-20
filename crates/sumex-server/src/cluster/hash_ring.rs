// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

pub(super) const VIRTUAL_NODES_PER_WORKER: usize = 64;
/// Consistent hash ring mapping `repo_id` onto preferred remote workers.
#[derive(Debug, Clone, Default)]
pub struct ConsistentHashRing {
    pub(super) ring: BTreeMap<u64, String>,
}

impl ConsistentHashRing {
    /// Rebuilds the hash ring from the given active `worker_ids`.
    pub fn rebuild(worker_ids: &[String]) -> Self {
        let mut ring = BTreeMap::new();
        for worker_id in worker_ids {
            for vnode in 0..VIRTUAL_NODES_PER_WORKER {
                let key = ring_hash(&format!("{worker_id}#v{vnode}"));
                ring.insert(key, worker_id.clone());
            }
        }
        Self { ring }
    }

    /// Returns candidate worker IDs ordered by ring affinity starting at `repo_id`'s hash.
    pub fn preference_order(&self, repo_id: &str) -> Vec<String> {
        if self.ring.is_empty() {
            return Vec::new();
        }
        let target = ring_hash(repo_id);
        let mut ordered = Vec::new();
        let mut seen = HashSet::new();

        for (_, wid) in self.ring.range(target..).chain(self.ring.range(..target)) {
            if seen.insert(wid.clone()) {
                ordered.push(wid.clone());
            }
        }
        ordered
    }
}

pub(super) fn ring_hash(key: &str) -> u64 {
    let digest = Sha256::digest(key.as_bytes());
    let bytes = digest
        .as_slice()
        .first_chunk::<8>()
        .copied()
        .unwrap_or([0u8; 8]);
    u64::from_be_bytes(bytes)
}
