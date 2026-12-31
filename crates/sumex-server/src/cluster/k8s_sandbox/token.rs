// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(in crate::cluster) const CLAIM_POLL_INITIAL_BACKOFF: Duration = Duration::from_millis(20);
pub(in crate::cluster) const CLAIM_POLL_MAX_BACKOFF: Duration = Duration::from_millis(500);
pub(in crate::cluster) const DEFAULT_K8S_TOKEN_REFRESH_TTL: Duration = Duration::from_secs(60);

pub(in crate::cluster) fn read_file_mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

pub(in crate::cluster) fn load_k8s_token_file(
    path: &Path,
) -> Result<(String, Option<std::time::SystemTime>)> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read K8s token file {}", path.display()))?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        anyhow::bail!("K8s token file {} is empty", path.display());
    }
    let mtime = read_file_mtime(path);
    Ok((trimmed, mtime))
}

#[derive(Debug)]
pub(in crate::cluster) struct K8sTokenCache {
    pub(in crate::cluster) token: String,
    pub(in crate::cluster) last_loaded_at: Instant,
    pub(in crate::cluster) last_mtime: Option<std::time::SystemTime>,
}

pub(in crate::cluster) const K8S_TOKEN_RING_SLOTS: u64 = 8;

#[derive(Debug)]
pub(in crate::cluster) struct K8sTokenProvider {
    pub(in crate::cluster) token_file: Option<PathBuf>,
    pub(in crate::cluster) refresh_ttl_ms: AtomicU64,
    pub(in crate::cluster) cache: RwLock<K8sTokenCache>,
    pub(in crate::cluster) redaction_vault: RwLock<Option<Arc<RwLock<sumex_policy::SecretVault>>>>,
    pub(in crate::cluster) secret_ring_seq: AtomicU64,
}

impl K8sTokenProvider {
    pub(in crate::cluster) fn new(
        initial_token: String,
        token_file: Option<PathBuf>,
        refresh_ttl: Duration,
    ) -> Result<Self> {
        let mut token = initial_token.trim().to_string();
        let mut last_mtime = None;
        if let Some(ref path) = token_file {
            last_mtime = read_file_mtime(path);
            if token.is_empty() {
                let (loaded, mtime) = load_k8s_token_file(path)?;
                token = loaded;
                last_mtime = mtime;
            }
        }
        let ttl_ms = u64::try_from(refresh_ttl.as_millis()).unwrap_or(u64::MAX);
        Ok(Self {
            token_file,
            refresh_ttl_ms: AtomicU64::new(ttl_ms),
            cache: RwLock::new(K8sTokenCache {
                token,
                last_loaded_at: Instant::now(),
                last_mtime,
            }),
            redaction_vault: RwLock::new(None),
            secret_ring_seq: AtomicU64::new(0),
        })
    }

    pub(in crate::cluster) fn register_token_in_vault(&self, token: &str) {
        let trimmed = token.trim();
        if trimmed.len() < 4 {
            return;
        }
        let vault_opt = self
            .redaction_vault
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(vault) = vault_opt {
            let slot = self.secret_ring_seq.fetch_add(1, Ordering::Relaxed) % K8S_TOKEN_RING_SLOTS;
            let key = format!("SUMEX_K8S_TOKEN_RING_{slot}");
            vault
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(key, trimmed);
        }
    }

    pub(in crate::cluster) fn attach_redaction_vault(
        &self,
        vault: Arc<RwLock<sumex_policy::SecretVault>>,
    ) {
        *self
            .redaction_vault
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(vault);
        let current = self
            .cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .token
            .clone();
        self.register_token_in_vault(&current);
    }

    pub(in crate::cluster) fn redact(&self, text: &str) -> String {
        let vault_opt = self
            .redaction_vault
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let mut scrubbed = match vault_opt {
            Some(vault) => vault
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .redact_str(text),
            None => sumex_policy::SecretVault::new().redact_str(text),
        };
        let current = self
            .cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .token
            .clone();
        let trimmed = current.trim();
        if trimmed.len() >= 4 {
            scrubbed = scrubbed.replace(trimmed, "[REDACTED_BY_SUMEX]");
        }
        scrubbed
    }

    pub(in crate::cluster) fn set_refresh_ttl(&self, ttl: Duration) {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        self.refresh_ttl_ms.store(ttl_ms, Ordering::Release);
    }

    pub(in crate::cluster) fn current_token(&self) -> String {
        let Some(ref path) = self.token_file else {
            return self
                .cache
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .token
                .clone();
        };

        let ttl = Duration::from_millis(self.refresh_ttl_ms.load(Ordering::Acquire));
        let (cached_token, needs_refresh) = {
            let guard = self.cache.read().unwrap_or_else(|p| p.into_inner());
            let disk_mtime = read_file_mtime(path);
            let mtime_changed = disk_mtime.is_some() && disk_mtime != guard.last_mtime;
            let ttl_elapsed = guard.last_loaded_at.elapsed() >= ttl;
            (guard.token.clone(), mtime_changed || ttl_elapsed)
        };

        if !needs_refresh {
            return cached_token;
        }

        match load_k8s_token_file(path) {
            Ok((fresh_token, mtime)) => {
                let changed = {
                    let mut guard = self.cache.write().unwrap_or_else(|p| p.into_inner());
                    let prev_changed = guard.token != fresh_token;
                    guard.token = fresh_token.clone();
                    guard.last_loaded_at = Instant::now();
                    guard.last_mtime = mtime;
                    prev_changed
                };
                if changed {
                    self.register_token_in_vault(&fresh_token);
                }
                fresh_token
            }
            Err(err) => {
                let redacted_err = self.redact(&format!("{err:#}"));
                warn!(
                    path = %path.display(),
                    error = %redacted_err,
                    "failed refreshing Kubernetes ServiceAccount token; continuing with cached token"
                );
                cached_token
            }
        }
    }

    pub(in crate::cluster) fn reload_on_unauthorized(&self, failed_token: &str) -> Option<String> {
        let path = self.token_file.as_ref()?;
        match load_k8s_token_file(path) {
            Ok((fresh_token, mtime)) => {
                let changed = {
                    let mut guard = self.cache.write().unwrap_or_else(|p| p.into_inner());
                    let prev_changed = guard.token != fresh_token;
                    guard.token = fresh_token.clone();
                    guard.last_loaded_at = Instant::now();
                    guard.last_mtime = mtime;
                    prev_changed
                };
                if changed {
                    self.register_token_in_vault(&fresh_token);
                }
                (fresh_token != failed_token).then_some(fresh_token)
            }
            Err(err) => {
                let redacted_err = self.redact(&format!("{err:#}"));
                warn!(
                    path = %path.display(),
                    error = %redacted_err,
                    "failed reloading Kubernetes ServiceAccount token after 401 Unauthorized"
                );
                None
            }
        }
    }
}

pub(in crate::cluster) async fn send_k8s_auth_request<F>(
    tokens: &K8sTokenProvider,
    operation: &str,
    mut build_request: F,
) -> std::result::Result<reqwest::Response, reqwest::Error>
where
    F: FnMut(&str) -> reqwest::RequestBuilder,
{
    let token = tokens.current_token();
    let resp = build_request(&token).send().await?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED
        && let Some(reloaded) = tokens.reload_on_unauthorized(&token)
    {
        debug!(
            operation = %operation,
            "retrying Kubernetes API request after ServiceAccount token reload"
        );
        return build_request(&reloaded).send().await;
    }
    Ok(resp)
}
