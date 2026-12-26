// SPDX-License-Identifier: Apache-2.0

use std::sync::Mutex;

/// Thread-safe fixed-bucket histogram supporting consistent Prometheus cumulative bucket exposition.
pub struct FixedHistogram {
    bounds: &'static [f64],
    state: Mutex<FixedHistogramState>,
}

struct FixedHistogramState {
    buckets: Vec<u64>,
    count: u64,
    sum: f64,
}

impl FixedHistogram {
    pub fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            state: Mutex::new(FixedHistogramState {
                buckets: vec![0; bounds.len()],
                count: 0,
                sum: 0.0,
            }),
        }
    }

    pub fn observe(&self, value: f64) {
        if !value.is_finite() || value < 0.0 {
            return;
        }
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (bound, bucket) in self.bounds.iter().zip(st.buckets.iter_mut()) {
            if value <= *bound {
                *bucket = bucket.saturating_add(1);
                break;
            }
        }
        st.count = st.count.saturating_add(1);
        st.sum += value;
    }

    pub fn snapshot(&self) -> (Vec<(f64, u64)>, u64, f64) {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut cumulative = 0u64;
        let mut out = Vec::with_capacity(self.bounds.len());
        for (bound, bucket) in self.bounds.iter().zip(st.buckets.iter()) {
            cumulative = cumulative.saturating_add(*bucket);
            out.push((*bound, cumulative));
        }
        (out, st.count, st.sum)
    }
}
