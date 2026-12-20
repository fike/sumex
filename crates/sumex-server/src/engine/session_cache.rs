// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;

pub(super) const MAX_SESSION_ATTEMPTS_CACHE: usize = 4096;
pub(super) const SESSION_ATTEMPTS_TTL_MS: u64 = 24 * 3600 * 1000;

#[derive(Debug, Clone, Copy)]
pub(super) struct SessionAttemptEntry {
    pub(super) attempt_number: u64,
    pub(super) last_updated_ms: u64,
    pub(super) seq: u64,
}

#[derive(Debug, Default)]
pub(super) struct SessionAttemptsCache {
    pub(super) entries: HashMap<String, SessionAttemptEntry>,
    pub(super) seq: u64,
}

impl SessionAttemptsCache {
    pub(super) fn get_attempt(&self, session_id: &str, now_ms: u64, ttl_ms: u64) -> Option<u64> {
        self.entries
            .get(session_id)
            .filter(|e| now_ms.saturating_sub(e.last_updated_ms) <= ttl_ms)
            .map(|e| e.attempt_number)
    }

    pub(super) fn remove_and_prune(&mut self, session_id: &str, now_ms: u64, ttl_ms: u64) {
        self.entries.remove(session_id);
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.last_updated_ms) <= ttl_ms);
    }

    pub(super) fn insert_bounded(
        &mut self,
        session_id: &str,
        attempt_number: u64,
        now_ms: u64,
        max_entries: usize,
        ttl_ms: u64,
    ) {
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.last_updated_ms) <= ttl_ms);
        if !self.entries.contains_key(session_id) && max_entries > 0 {
            while self.entries.len() >= max_entries {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| (v.last_updated_ms, v.seq))
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }
        if max_entries > 0 {
            self.seq = self.seq.wrapping_add(1);
            self.entries.insert(
                session_id.to_string(),
                SessionAttemptEntry {
                    attempt_number,
                    last_updated_ms: now_ms,
                    seq: self.seq,
                },
            );
        }
    }
}
