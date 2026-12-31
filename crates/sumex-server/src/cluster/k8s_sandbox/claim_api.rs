// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(in crate::cluster) fn is_non_retryable_k8s_poll_status(status: reqwest::StatusCode) -> bool {
    status.is_client_error()
        && status != reqwest::StatusCode::REQUEST_TIMEOUT
        && status != reqwest::StatusCode::TOO_MANY_REQUESTS
}

pub(in crate::cluster) fn parse_retry_after(
    headers: &reqwest::header::HeaderMap,
) -> Option<Duration> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

pub(in crate::cluster) const DELETE_CLAIM_MAX_ATTEMPTS: usize = 3;
pub(in crate::cluster) const DELETE_CLAIM_INITIAL_BACKOFF: Duration = Duration::from_millis(50);
pub(in crate::cluster) const DELETE_CLAIM_MAX_RETRY_AFTER: Duration = Duration::from_secs(2);
pub(in crate::cluster) const MAX_REAP_PAGES: usize = 64;

pub(in crate::cluster) fn is_retryable_k8s_delete_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

pub(in crate::cluster) async fn delete_claim_request(
    client: &reqwest::Client,
    url: &str,
    tokens: &K8sTokenProvider,
    claim_name: &str,
) -> Result<(), RunnerError> {
    let mut backoff = DELETE_CLAIM_INITIAL_BACKOFF;
    for attempt in 0..DELETE_CLAIM_MAX_ATTEMPTS {
        let is_last = attempt + 1 >= DELETE_CLAIM_MAX_ATTEMPTS;
        let resp = match send_k8s_auth_request(tokens, claim_name, |tok| {
            client.delete(url).bearer_auth(tok)
        })
        .await
        {
            Ok(r) => r,
            Err(e) => {
                let redacted_err = tokens.redact(&e.to_string());
                if !is_last {
                    warn!(
                        claim = %claim_name,
                        attempt = attempt + 1,
                        error = %redacted_err,
                        "transient error deleting SandboxClaim; retrying"
                    );
                    tokio::time::sleep(crate::http_util::jittered_backoff(
                        backoff,
                        DELETE_CLAIM_MAX_RETRY_AFTER,
                    ))
                    .await;
                    backoff = backoff.saturating_mul(2).min(DELETE_CLAIM_MAX_RETRY_AFTER);
                    continue;
                }
                warn!(claim = %claim_name, error = %redacted_err, "failed deleting SandboxClaim");
                return Err(RunnerError::Remote(format!(
                    "delete SandboxClaim {claim_name}: {redacted_err}"
                )));
            }
        };
        let status = resp.status();
        if status.is_success() {
            debug!(claim = %claim_name, %status, "deleted ephemeral SandboxClaim");
            return Ok(());
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            debug!(claim = %claim_name, "ephemeral SandboxClaim already deleted (404 NotFound)");
            return Ok(());
        }
        let retry_after = parse_retry_after(resp.headers());
        if !is_last && is_retryable_k8s_delete_status(status) {
            let sleep_for = retry_after
                .unwrap_or_else(|| {
                    crate::http_util::jittered_backoff(backoff, DELETE_CLAIM_MAX_RETRY_AFTER)
                })
                .min(DELETE_CLAIM_MAX_RETRY_AFTER);
            warn!(
                claim = %claim_name,
                attempt = attempt + 1,
                %status,
                sleep_ms = sleep_for.as_millis() as u64,
                "transient HTTP status deleting SandboxClaim; retrying"
            );
            tokio::time::sleep(sleep_for).await;
            backoff = backoff.saturating_mul(2).min(DELETE_CLAIM_MAX_RETRY_AFTER);
            continue;
        }
        let body = tokens.redact(
            &crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default(),
        );
        warn!(
            claim = %claim_name,
            %status,
            body = %body,
            "failed deleting SandboxClaim"
        );
        return Err(RunnerError::Remote(format!(
            "delete SandboxClaim {claim_name} failed ({status}): {body}"
        )));
    }
    Err(RunnerError::Remote(format!(
        "delete SandboxClaim {claim_name} exhausted retry attempts"
    )))
}

pub(in crate::cluster) const DEFAULT_K8S_CLAIM_TTL_SECS: u64 = 3600;
pub(in crate::cluster) const K8S_MANAGED_BY_LABEL_KEY: &str = "app.kubernetes.io/managed-by";
pub(in crate::cluster) const K8S_MANAGED_BY_LABEL_VAL: &str = "sumex-server";
pub(in crate::cluster) const K8S_OWNER_LABEL_KEY: &str = "sumex.dev/control-plane";
pub(in crate::cluster) const K8S_POOL_LABEL_KEY: &str = "sumex.dev/warm-pool";
pub(in crate::cluster) const K8S_CREATED_AT_ANNOTATION_KEY: &str = "sumex.dev/created-at-unix-secs";
pub(in crate::cluster) const K8S_TTL_SECS_ANNOTATION_KEY: &str = "sumex.dev/ttl-secs";

pub(in crate::cluster) type ClaimCleanupTaskList =
    Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>;

pub(in crate::cluster) fn register_cleanup_task(
    tasks: &ClaimCleanupTaskList,
    task: tokio::task::JoinHandle<()>,
) {
    let mut list = tasks.lock().unwrap_or_else(|p| p.into_inner());
    push_cleanup_task_pruned(&mut list, task);
}

pub(in crate::cluster) struct SandboxClaimGuard {
    pub(in crate::cluster) client: reqwest::Client,
    pub(in crate::cluster) url: String,
    pub(in crate::cluster) tokens: Arc<K8sTokenProvider>,
    pub(in crate::cluster) claim_name: String,
    pub(in crate::cluster) armed: bool,
    pub(in crate::cluster) cleanup_tasks: Option<ClaimCleanupTaskList>,
    pub(in crate::cluster) live_claims: Option<Arc<std::sync::Mutex<HashSet<String>>>>,
    pub(in crate::cluster) permit: Option<OwnedSemaphorePermit>,
    pub(in crate::cluster) permit_notify: Option<Arc<Notify>>,
}

impl SandboxClaimGuard {
    pub(in crate::cluster) fn new(
        client: reqwest::Client,
        url: String,
        tokens: Arc<K8sTokenProvider>,
        claim_name: String,
    ) -> Self {
        Self {
            client,
            url,
            tokens,
            claim_name,
            armed: true,
            cleanup_tasks: None,
            live_claims: None,
            permit: None,
            permit_notify: None,
        }
    }

    pub(in crate::cluster) fn with_cleanup_tasks(mut self, tasks: ClaimCleanupTaskList) -> Self {
        self.cleanup_tasks = Some(tasks);
        self
    }

    pub(in crate::cluster) fn with_live_claims(
        mut self,
        live_claims: Arc<std::sync::Mutex<HashSet<String>>>,
    ) -> Self {
        live_claims
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(self.claim_name.clone());
        self.live_claims = Some(live_claims);
        self
    }

    pub(in crate::cluster) fn with_permit(mut self, permit: OwnedSemaphorePermit) -> Self {
        self.permit = Some(permit);
        self
    }

    pub(in crate::cluster) fn with_permit_notify(mut self, notify: Arc<Notify>) -> Self {
        self.permit_notify = Some(notify);
        self
    }

    pub(in crate::cluster) fn disarm(&mut self) {
        self.armed = false;
        if let Some(live) = self.live_claims.take() {
            live.lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.claim_name);
        }
    }

    pub(in crate::cluster) async fn cleanup(mut self) {
        if !self.armed {
            if let Some(live) = self.live_claims.take() {
                live.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&self.claim_name);
            }
            drop(self.permit.take());
            if let Some(notify) = self.permit_notify.take() {
                notify.notify_waiters();
            }
            return;
        }
        // Keep armed=true while the awaited DELETE runs so if cleanup itself is cancelled
        // mid-flight, Drop still spawns a best-effort detached DELETE task.
        // self.permit also remains held until DELETE completes (or moves into the Drop task).
        let _ = delete_claim_request(&self.client, &self.url, &self.tokens, &self.claim_name).await;
        self.armed = false;
        if let Some(live) = self.live_claims.take() {
            live.lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.claim_name);
        }
        drop(self.permit.take());
        if let Some(notify) = self.permit_notify.take() {
            notify.notify_waiters();
        }
    }
}

impl Drop for SandboxClaimGuard {
    fn drop(&mut self) {
        if !self.armed {
            if let Some(live) = self.live_claims.take() {
                live.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&self.claim_name);
            }
            drop(self.permit.take());
            if let Some(notify) = self.permit_notify.take() {
                notify.notify_waiters();
            }
            return;
        }
        self.armed = false;
        let client = self.client.clone();
        let url = self.url.clone();
        let tokens = self.tokens.clone();
        let claim_name = self.claim_name.clone();
        let live_claims = self.live_claims.take();
        let permit = self.permit.take();
        let permit_notify = self.permit_notify.take();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let join = handle.spawn(async move {
                    let _ = delete_claim_request(&client, &url, &tokens, &claim_name).await;
                    if let Some(live) = live_claims {
                        live.lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .remove(&claim_name);
                    }
                    drop(permit);
                    if let Some(notify) = permit_notify {
                        notify.notify_waiters();
                    }
                });
                if let Some(tasks) = self.cleanup_tasks.clone() {
                    register_cleanup_task(&tasks, join);
                }
            }
            Err(_) => {
                if let Some(live) = live_claims {
                    live.lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&claim_name);
                }
                drop(permit);
                if let Some(notify) = permit_notify {
                    notify.notify_waiters();
                }
                warn!(
                    claim = %claim_name,
                    "SandboxClaim dropped outside active Tokio runtime; skipping async cleanup"
                );
            }
        }
    }
}

impl K8sSandboxPoolRunner {
    /// Releases all active run-scoped leases and awaits pending `Drop`-spawned `SandboxClaim` DELETE tasks up to `timeout`.
    pub async fn drain_claim_cleanups(&self, timeout: Duration) -> usize {
        let leased: Vec<Arc<RunSandboxLease>> = {
            let mut map = self.run_leases.lock().await;
            map.drain().map(|(_, lease)| lease).collect()
        };
        let mut cleanups = Vec::new();
        for lease in leased {
            let drained: Vec<Arc<ActiveRunClaim>> = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                inner.released = true;
                std::mem::take(&mut inner.active)
            };
            lease.notify.notify_waiters();
            cleanups.extend(drained);
        }
        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut list = self.cleanup_tasks.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *list)
        };
        let count = cleanups.len() + handles.len();
        if count == 0 {
            return 0;
        }
        let _ = tokio::time::timeout(timeout, async {
            let delete_futs = cleanups.into_iter().map(cleanup_active_claim_arc);
            let join_futs = handles.into_iter().map(|h| async move {
                let _ = h.await;
            });
            let _ = tokio::join!(
                futures::future::join_all(delete_futs),
                futures::future::join_all(join_futs)
            );
        })
        .await;
        count
    }

    /// Lists managed `SandboxClaim`s for this warm pool across all K8s continuation pages and
    /// deletes any whose TTL has expired.
    pub async fn reap_orphaned_claims(&self, now_unix_secs: u64) -> Result<usize, RunnerError> {
        self.reap_orphaned_claims_inner(now_unix_secs, false).await
    }

    /// Reaps expired orphaned claims as well as any claim owned by a previous control-plane
    /// `owner_id` (even before TTL expiry), sparing claims tracked in `run_leases` or
    /// `live_claim_names`.
    pub async fn reap_orphaned_claims_on_startup(
        &self,
        now_unix_secs: u64,
    ) -> Result<usize, RunnerError> {
        self.reap_orphaned_claims_inner(now_unix_secs, true).await
    }

    async fn reap_orphaned_claims_inner(
        &self,
        now_unix_secs: u64,
        reap_stale_owners: bool,
    ) -> Result<usize, RunnerError> {
        let collection_url = self.claim_collection_url();
        let active_claim_names: std::collections::HashSet<String> = {
            let mut names: std::collections::HashSet<String> = self
                .live_claim_names
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .cloned()
                .collect();
            let leases: Vec<Arc<RunSandboxLease>> =
                self.run_leases.lock().await.values().cloned().collect();
            for lease in leases {
                let inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                for claim in &inner.active {
                    names.insert(claim.claim_name.clone());
                }
            }
            names
        };
        let selector = format!(
            "{K8S_MANAGED_BY_LABEL_KEY}={K8S_MANAGED_BY_LABEL_VAL},{K8S_POOL_LABEL_KEY}={}",
            self.cfg.warm_pool
        );
        let mut continue_token: Option<String> = None;
        let mut reaped = 0usize;

        for _page in 0..MAX_REAP_PAGES {
            let mut query: Vec<(&str, &str)> =
                vec![("labelSelector", selector.as_str()), ("limit", "100")];
            if let Some(ref tok) = continue_token {
                query.push(("continue", tok.as_str()));
            }
            let resp = send_k8s_auth_request(&self.tokens, "reap-list", |tok| {
                self.client
                    .get(&collection_url)
                    .query(&query)
                    .bearer_auth(tok)
            })
            .await
            .map_err(|e| {
                RunnerError::Remote(format!(
                    "list SandboxClaims for reap: {}",
                    self.tokens.redact(&e.to_string())
                ))
            })?;
            let status = resp.status();
            if !status.is_success() {
                let body = self.tokens.redact(
                    &crate::http_util::read_capped_text(
                        resp,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default(),
                );
                return Err(RunnerError::Remote(format!(
                    "list SandboxClaims failed ({status}): {body}"
                )));
            }
            let doc: Value =
                crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                    .await
                    .map_err(|e| {
                        RunnerError::Remote(format!(
                            "decode SandboxClaim list JSON: {}",
                            self.tokens.redact(&e.to_string())
                        ))
                    })?;
            if let Some(items) = doc.get("items").and_then(Value::as_array) {
                for item in items {
                    let Some(name) = item.pointer("/metadata/name").and_then(Value::as_str) else {
                        continue;
                    };
                    if validate_k8s_dns_label(name, "metadata.name").is_err() {
                        continue;
                    }
                    let created_secs = item
                        .pointer(&format!(
                            "/metadata/annotations/{}",
                            K8S_CREATED_AT_ANNOTATION_KEY.replace('/', "~1")
                        ))
                        .and_then(Value::as_str)
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let ttl_secs = item
                        .pointer(&format!(
                            "/metadata/annotations/{}",
                            K8S_TTL_SECS_ANNOTATION_KEY.replace('/', "~1")
                        ))
                        .and_then(Value::as_str)
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(self.claim_ttl_secs);
                    let stale_owner = reap_stale_owners
                        && item
                            .pointer(&format!(
                                "/metadata/labels/{}",
                                K8S_OWNER_LABEL_KEY.replace('/', "~1")
                            ))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .is_some_and(|owner| !owner.is_empty() && owner != self.owner_id);
                    let expired = created_secs
                        .is_some_and(|created| created.saturating_add(ttl_secs) <= now_unix_secs);
                    if (expired || stale_owner)
                        && !active_claim_names.contains(name)
                        && delete_claim_request(
                            &self.client,
                            &self.claim_item_url(name),
                            &self.tokens,
                            name,
                        )
                        .await
                        .is_ok()
                    {
                        reaped = reaped.saturating_add(1);
                    }
                }
            }
            let next_continue = doc
                .pointer("/metadata/continue")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            match next_continue {
                Some(tok) => continue_token = Some(tok),
                None => break,
            }
        }
        Ok(reaped)
    }

    pub(in crate::cluster) fn claim_collection_url(&self) -> String {
        format!(
            "{}/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/{}/sandboxclaims",
            self.cfg.api_url.trim_end_matches('/'),
            self.cfg.namespace
        )
    }

    pub(in crate::cluster) fn claim_item_url(&self, name: &str) -> String {
        format!("{}/{name}", self.claim_collection_url())
    }

    pub(in crate::cluster) fn pod_item_url(&self, pod_name: &str) -> String {
        format!(
            "{}/api/v1/namespaces/{}/pods/{pod_name}",
            self.cfg.api_url.trim_end_matches('/'),
            self.cfg.namespace
        )
    }

    pub(in crate::cluster) async fn create_claim_guarded(
        &self,
        claim_name: &str,
        guard: &mut SandboxClaimGuard,
    ) -> Result<(), RunnerError> {
        let now_secs = unix_now_ms() / 1000;
        let body = json!({
            "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
            "kind": "SandboxClaim",
            "metadata": {
                "name": claim_name,
                "namespace": self.cfg.namespace,
                "labels": {
                    K8S_MANAGED_BY_LABEL_KEY: K8S_MANAGED_BY_LABEL_VAL,
                    K8S_OWNER_LABEL_KEY: self.owner_id,
                    K8S_POOL_LABEL_KEY: self.cfg.warm_pool,
                },
                "annotations": {
                    K8S_CREATED_AT_ANNOTATION_KEY: now_secs.to_string(),
                    K8S_TTL_SECS_ANNOTATION_KEY: self.claim_ttl_secs.to_string(),
                },
            },
            "spec": {
                "warmPoolRef": {
                    "name": self.cfg.warm_pool,
                }
            }
        });
        let url = self.claim_collection_url();
        let resp = match send_k8s_auth_request(&self.tokens, claim_name, |tok| {
            self.client.post(&url).bearer_auth(tok).json(&body)
        })
        .await
        {
            Ok(r) => r,
            Err(e) => {
                if e.is_connect() {
                    guard.disarm();
                }
                return Err(RunnerError::Remote(format!(
                    "create SandboxClaim {claim_name}: {}",
                    self.tokens.redact(&e.to_string())
                )));
            }
        };
        if !resp.status().is_success() {
            let status = resp.status();
            if matches!(
                status,
                reqwest::StatusCode::BAD_REQUEST
                    | reqwest::StatusCode::UNAUTHORIZED
                    | reqwest::StatusCode::FORBIDDEN
                    | reqwest::StatusCode::NOT_FOUND
                    | reqwest::StatusCode::UNPROCESSABLE_ENTITY
            ) {
                guard.disarm();
            }
            let text = self.tokens.redact(
                &crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            return Err(RunnerError::Remote(format!(
                "create SandboxClaim {claim_name} failed ({status}): {text}"
            )));
        }
        Ok(())
    }

    pub(in crate::cluster) async fn wait_for_claim_pod_ip(
        &self,
        claim_name: &str,
    ) -> Result<(String, String), RunnerError> {
        let mut shutdown_rx = self.shutdown_rx.clone();
        let started_at = Instant::now();
        let deadline = started_at + self.cfg.claim_timeout;
        let unreconciled_deadline = (!self.unreconciled_grace_timeout.is_zero())
            .then_some(started_at + self.unreconciled_grace_timeout);
        let mut ever_reconciled = false;
        let mut backoff = CLAIM_POLL_INITIAL_BACKOFF;
        loop {
            if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(RunnerError::Remote(format!(
                    "server shutting down while polling SandboxClaim {claim_name}"
                )));
            }
            let url = self.claim_item_url(claim_name);
            let resp = match send_k8s_auth_request(&self.tokens, claim_name, |tok| {
                self.client.get(&url).bearer_auth(tok)
            })
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(RunnerError::Remote(format!(
                            "poll SandboxClaim {claim_name}: {}",
                            self.tokens.redact(&e.to_string())
                        )));
                    }
                    warn!(
                        claim = %claim_name,
                        error = %self.tokens.redact(&e.to_string()),
                        "transient transport error polling SandboxClaim; retrying with backoff"
                    );
                    let sleep_for =
                        crate::http_util::jittered_backoff(backoff, CLAIM_POLL_MAX_BACKOFF)
                            .min(deadline.saturating_duration_since(now));
                    tokio::select! {
                        biased;
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                            return Err(RunnerError::Remote(format!(
                                "server shutting down while polling SandboxClaim {claim_name}"
                            )));
                        }
                        () = tokio::time::sleep(sleep_for) => {}
                    }
                    backoff = backoff.saturating_mul(2).min(CLAIM_POLL_MAX_BACKOFF);
                    continue;
                }
            };
            let status = resp.status();
            let retry_after = parse_retry_after(resp.headers());
            if status.is_success() {
                let doc: Value = crate::http_util::read_capped_json(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await
                .map_err(|e| {
                    RunnerError::Remote(format!(
                        "decode SandboxClaim JSON: {}",
                        self.tokens.redact(&e.to_string())
                    ))
                })?;
                if !ever_reconciled && is_claim_status_reconciled(&doc) {
                    ever_reconciled = true;
                }
                let is_ready = doc
                    .pointer("/status/conditions")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|c| {
                            c.get("type").and_then(|v| v.as_str()) == Some("Ready")
                                && c.get("status").and_then(|v| v.as_str()) == Some("True")
                        })
                    })
                    .unwrap_or(false);

                if is_ready {
                    let sb_name = doc
                        .pointer("/status/sandbox/name")
                        .and_then(|v| v.as_str())
                        .unwrap_or(claim_name)
                        .to_string();
                    validate_k8s_dns_label(&sb_name, "sandbox.name")
                        .map_err(|e| RunnerError::Remote(self.tokens.redact(&e.to_string())))?;
                    if let Some(ip) = doc
                        .pointer("/status/sandbox/podIPs")
                        .and_then(|v| v.as_array())
                        .and_then(|ips| ips.first())
                        .and_then(|v| {
                            v.as_str()
                                .or_else(|| v.get("ip").and_then(|ip| ip.as_str()))
                        })
                        && !ip.is_empty()
                    {
                        let parsed_ip = validate_pod_ip(ip)
                            .map_err(|e| RunnerError::Remote(self.tokens.redact(&e.to_string())))?;
                        return Ok((sb_name, parsed_ip.to_string()));
                    }
                    if let Some(ip) = self.fetch_pod_ip(&sb_name).await? {
                        let parsed_ip = validate_pod_ip(&ip)
                            .map_err(|e| RunnerError::Remote(self.tokens.redact(&e.to_string())))?;
                        return Ok((sb_name, parsed_ip.to_string()));
                    }
                } else {
                    if let Some(detail) = detect_terminal_claim_failure(&doc) {
                        return Err(RunnerError::Remote(format!(
                            "SandboxClaim {claim_name} failed scheduling: {}",
                            self.tokens.redact(&detail)
                        )));
                    }
                    if let Some(sb_name) = doc
                        .pointer("/status/sandbox/name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        && validate_k8s_dns_label(sb_name, "sandbox.name").is_ok()
                        && let Some(detail) = self.fetch_pod_terminal_failure(sb_name).await
                    {
                        return Err(RunnerError::Remote(format!(
                            "SandboxClaim {claim_name} pod '{sb_name}' failed scheduling: {}",
                            self.tokens.redact(&detail)
                        )));
                    }
                }
            } else if is_non_retryable_k8s_poll_status(status) {
                let text = self.tokens.redact(
                    &crate::http_util::read_capped_text(
                        resp,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default(),
                );
                return Err(RunnerError::Remote(format!(
                    "poll SandboxClaim {claim_name} failed ({status}): {text}"
                )));
            } else {
                warn!(
                    claim = %claim_name,
                    %status,
                    "transient error polling SandboxClaim; retrying with backoff"
                );
            }

            let now = Instant::now();
            if !ever_reconciled
                && let Some(grace_deadline) = unreconciled_deadline
                && now >= grace_deadline
            {
                return Err(RunnerError::Remote(format!(
                    "Pool B SandboxClaim {claim_name} remained unreconciled (empty status) after {}ms — agent-sandbox-controller may be unavailable",
                    self.unreconciled_grace_timeout.as_millis()
                )));
            }
            if now >= deadline {
                return Err(RunnerError::Remote(format!(
                    "SandboxClaim {claim_name} did not become Ready with podIP within {}ms",
                    self.cfg.claim_timeout.as_millis()
                )));
            }
            let effective_deadline =
                if !ever_reconciled && let Some(grace_deadline) = unreconciled_deadline {
                    deadline.min(grace_deadline)
                } else {
                    deadline
                };
            let sleep_for = retry_after
                .unwrap_or_else(|| {
                    crate::http_util::jittered_backoff(backoff, CLAIM_POLL_MAX_BACKOFF)
                })
                .min(effective_deadline.saturating_duration_since(now));
            tokio::select! {
                biased;
                () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                    return Err(RunnerError::Remote(format!(
                        "server shutting down while polling SandboxClaim {claim_name}"
                    )));
                }
                () = tokio::time::sleep(sleep_for) => {}
            }
            backoff = backoff.saturating_mul(2).min(CLAIM_POLL_MAX_BACKOFF);
        }
    }

    pub(in crate::cluster) async fn fetch_pod_ip(
        &self,
        pod_name: &str,
    ) -> Result<Option<String>, RunnerError> {
        let url = self.pod_item_url(pod_name);
        let resp = match send_k8s_auth_request(&self.tokens, pod_name, |tok| {
            self.client.get(&url).bearer_auth(tok)
        })
        .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    pod = %pod_name,
                    error = %self.tokens.redact(&e.to_string()),
                    "transient transport error fetching pod IP; retrying"
                );
                return Ok(None);
            }
        };
        let status = resp.status();
        if !status.is_success() {
            if status != reqwest::StatusCode::NOT_FOUND && is_non_retryable_k8s_poll_status(status)
            {
                let text = self.tokens.redact(
                    &crate::http_util::read_capped_text(
                        resp,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default(),
                );
                return Err(RunnerError::Remote(format!(
                    "get pod {pod_name} failed ({status}): {text}"
                )));
            }
            return Ok(None);
        }
        let doc: Value =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await
                .map_err(|e| {
                    RunnerError::Remote(format!(
                        "decode pod JSON: {}",
                        self.tokens.redact(&e.to_string())
                    ))
                })?;
        match doc
            .pointer("/status/podIP")
            .and_then(|v| v.as_str())
            .filter(|ip| !ip.is_empty())
        {
            Some(ip) => {
                let parsed = validate_pod_ip(ip)
                    .map_err(|e| RunnerError::Remote(self.tokens.redact(&e.to_string())))?;
                Ok(Some(parsed.to_string()))
            }
            None => Ok(None),
        }
    }

    pub(in crate::cluster) async fn fetch_pod_terminal_failure(
        &self,
        pod_name: &str,
    ) -> Option<String> {
        let url = self.pod_item_url(pod_name);
        let resp = send_k8s_auth_request(&self.tokens, pod_name, |tok| {
            self.client.get(&url).bearer_auth(tok)
        })
        .await
        .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let doc: Value =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await
                .ok()?;
        detect_terminal_claim_failure(&doc)
    }

    pub(in crate::cluster) async fn inspect_pod_oom_killed(
        &self,
        pod_name: &str,
    ) -> Option<PodOomDiagnostic> {
        validate_k8s_dns_label(pod_name, "sandbox.name").ok()?;
        let url = self.pod_item_url(pod_name);
        for attempt in 0..2 {
            let resp = send_k8s_auth_request(&self.tokens, pod_name, |tok| {
                self.client.get(&url).bearer_auth(tok)
            })
            .await
            .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let doc: Value =
                crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                    .await
                    .ok()?;
            if let Some(oom) = detect_pod_oom_killed(&doc) {
                return Some(oom);
            }
            if attempt == 0
                && doc.pointer("/status/phase").and_then(|v| v.as_str()) == Some("Running")
            {
                tokio::time::sleep(POD_OOM_RECHECK_DELAY).await;
                continue;
            }
            return None;
        }
        None
    }

    #[cfg(test)]
    pub(in crate::cluster) async fn delete_claim_checked(
        &self,
        claim_name: &str,
    ) -> Result<(), RunnerError> {
        delete_claim_request(
            &self.client,
            &self.claim_item_url(claim_name),
            &self.tokens,
            claim_name,
        )
        .await
    }
}
