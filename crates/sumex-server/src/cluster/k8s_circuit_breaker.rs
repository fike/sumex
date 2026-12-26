// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Configuration for `K8sSandboxPoolRunner` (Pool B: `agent-sandbox` `SandboxWarmPool` + Kata/gVisor).
#[derive(Debug, Clone)]
pub struct K8sSandboxConfig {
    pub api_url: String,
    pub namespace: String,
    pub warm_pool: String,
    pub bearer_token: String,
    pub token_file: Option<PathBuf>,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub worker_port: u16,
    pub control_plane_advertise_url: String,
    pub claim_timeout: Duration,
    pub worker_auth_token: Option<String>,
}

/// Point-in-time Pool B (`K8sSandboxPoolRunner`) health and circuit-breaker snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolBHealthSnapshot {
    pub claims_in_flight: u64,
    pub circuit_breaker_open: bool,
    pub consecutive_failures: u32,
}

#[derive(Debug)]
struct PoolBCircuitBreakerState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
    half_open_probe_in_flight: bool,
    threshold: u32,
    base_backoff: Duration,
    max_backoff: Duration,
}

#[derive(Debug)]
pub(super) struct PoolBCircuitBreaker {
    state: std::sync::Mutex<PoolBCircuitBreakerState>,
}

pub(super) struct PoolBCircuitProbeGuard(Arc<PoolBCircuitBreaker>);

impl Drop for PoolBCircuitProbeGuard {
    fn drop(&mut self) {
        let mut st = self.0.state.lock().unwrap_or_else(|p| p.into_inner());
        st.half_open_probe_in_flight = false;
    }
}

impl PoolBCircuitBreaker {
    pub(super) fn new(threshold: u32, base_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            state: std::sync::Mutex::new(PoolBCircuitBreakerState {
                consecutive_failures: 0,
                open_until: None,
                half_open_probe_in_flight: false,
                threshold,
                base_backoff,
                max_backoff: max_backoff.max(base_backoff),
            }),
        }
    }

    pub(super) fn check_open(&self, now: Instant) -> Result<(), (u32, Duration)> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(until) = st.open_until
            && now < until
        {
            return Err((
                st.consecutive_failures,
                until.saturating_duration_since(now),
            ));
        }
        if st.half_open_probe_in_flight {
            return Err((st.consecutive_failures, Duration::from_secs(1)));
        }
        Ok(())
    }

    pub(super) fn try_acquire_circuit_slot(
        self: &Arc<Self>,
        now: Instant,
    ) -> Result<Option<PoolBCircuitProbeGuard>, (u32, Duration)> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(until) = st.open_until {
            if now < until {
                return Err((
                    st.consecutive_failures,
                    until.saturating_duration_since(now),
                ));
            }
            if st.half_open_probe_in_flight {
                return Err((st.consecutive_failures, Duration::from_secs(1)));
            }
            st.half_open_probe_in_flight = true;
            return Ok(Some(PoolBCircuitProbeGuard(Arc::clone(self))));
        }
        Ok(None)
    }

    pub(super) fn record_success(&self) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.consecutive_failures = 0;
        st.open_until = None;
        st.half_open_probe_in_flight = false;
    }

    pub(super) fn record_failure(&self, now: Instant) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.half_open_probe_in_flight = false;
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.threshold > 0 && st.consecutive_failures >= st.threshold {
            let shift = st.consecutive_failures.saturating_sub(st.threshold).min(4);
            let backoff = st
                .base_backoff
                .saturating_mul(1u32 << shift)
                .min(st.max_backoff);
            st.open_until = Some(now + backoff);
            true
        } else {
            false
        }
    }

    pub(super) fn snapshot(&self, now: Instant) -> (bool, u32) {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let open = st.open_until.is_some_and(|until| now < until);
        (open, st.consecutive_failures)
    }
}
