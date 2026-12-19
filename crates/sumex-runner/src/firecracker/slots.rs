// SPDX-License-Identifier: Apache-2.0

use crate::RunnerError;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Concurrent slot allocator for parallel Firecracker microVM snapshot restores.
/// Each slot owns an instance-scoped vsock UDS path and snapshot pair,
/// allowing parallel DAG waves to execute concurrently without UDS collisions.
#[derive(Clone)]
pub struct SlotPool {
    sem: Arc<Semaphore>,
    free: Arc<std::sync::Mutex<VecDeque<usize>>>,
}

pub struct SlotGuard {
    pub slot_id: usize,
    free: Arc<std::sync::Mutex<VecDeque<usize>>>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let mut q = self
            .free
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        q.push_back(self.slot_id);
    }
}

impl SlotPool {
    pub fn new(slots: usize) -> Self {
        let count = slots.max(1);
        let free: VecDeque<usize> = (0..count).collect();
        Self {
            sem: Arc::new(Semaphore::new(count)),
            free: Arc::new(std::sync::Mutex::new(free)),
        }
    }

    pub async fn acquire(&self) -> Result<SlotGuard, RunnerError> {
        let permit = self
            .sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| RunnerError::Firecracker(format!("slot pool closed: {e}")))?;
        let slot_id = self
            .free
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
            .ok_or_else(|| RunnerError::Firecracker("slot pool exhausted".into()))?;
        Ok(SlotGuard {
            slot_id,
            free: self.free.clone(),
            _permit: permit,
        })
    }
}
