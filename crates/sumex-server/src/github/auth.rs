// SPDX-License-Identifier: Apache-2.0

use super::GitHubPoller;
use super::api::parse_rfc3339_utc_ms;
use super::git_mirror::validate_repo_slug;
use anyhow::{Context, Result};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sumex_core::cas::unix_now_ms;

#[derive(Debug, Clone)]
pub struct GitHubAppAuth {
    pub app_id: String,
    pub private_key_pem: Vec<u8>,
    pub installation_id: Option<u64>,
}

#[derive(Debug, Clone)]
pub(super) struct SumexBotIdentity {
    pub(super) logins: Vec<String>,
    pub(super) app_id: Option<u64>,
}

#[derive(Debug, Clone)]
pub(super) struct CachedInstallationToken {
    pub(super) token: String,
    pub(super) expires_at_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct GitHubAppJwtClaims {
    pub(super) iat: u64,
    pub(super) exp: u64,
    pub(super) iss: String,
}

/// Mints a GitHub App installation access token for `repo` (auto-discovering `installation_id`
/// if omitted) and returns `(token, expires_at_unix_ms)`.
pub(crate) async fn mint_installation_token(
    client: &reqwest::Client,
    api_base_url: &str,
    app: &GitHubAppAuth,
    repo: &str,
) -> Result<(String, u64)> {
    validate_repo_slug(repo)?;
    let now_ms = unix_now_ms();
    let jwt = build_app_jwt(&app.app_id, &app.private_key_pem, now_ms / 1000)?;
    let api_base = api_base_url.trim_end_matches('/');

    let installation_id = match app.installation_id {
        Some(id) => id,
        None => {
            let inst_url = format!("{api_base}/repos/{repo}/installation");
            let resp = client
                .get(&inst_url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .bearer_auth(&jwt)
                .send()
                .await
                .context("GitHub API GET repo installation failed")?;
            let st = resp.status();
            if !st.is_success() {
                let raw_body = crate::http_util::read_capped_text(
                    resp,
                    crate::http_util::MAX_ERROR_BODY_BYTES,
                )
                .await
                .unwrap_or_default();
                let body = raw_body.replace(&jwt, "[REDACTED]");
                anyhow::bail!("GitHub App installation lookup {inst_url} returned {st}: {body}");
            }
            let val: serde_json::Value =
                crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                    .await?;
            val.get("id")
                .and_then(|v| v.as_u64())
                .context("missing installation id in GitHub response")?
        }
    };

    let token_url = format!("{api_base}/app/installations/{installation_id}/access_tokens");
    let resp = client
        .post(&token_url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .bearer_auth(&jwt)
        .send()
        .await
        .context("GitHub API POST installation access_tokens failed")?;
    let st = resp.status();
    if !st.is_success() {
        let raw_body =
            crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
        let body = raw_body.replace(&jwt, "[REDACTED]");
        anyhow::bail!("GitHub App access_tokens {token_url} returned {st}: {body}");
    }
    let val: serde_json::Value =
        crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES).await?;
    let token = val
        .get("token")
        .and_then(|v| v.as_str())
        .context("missing token in GitHub App access_tokens response")?
        .to_string();
    let expires_at_ms = val
        .get("expires_at")
        .and_then(|v| v.as_str())
        .and_then(parse_rfc3339_utc_ms)
        .unwrap_or_else(|| unix_now_ms() + 55 * 60 * 1000);
    Ok((token, expires_at_ms))
}

/// Builds a short-lived RS256 JWT (`exp - iat = 600s`) for GitHub App authentication.
pub fn build_app_jwt(app_id: &str, pem_bytes: &[u8], now_secs: u64) -> Result<String> {
    let claims = GitHubAppJwtClaims {
        iat: now_secs.saturating_sub(60),
        exp: now_secs + 540,
        iss: app_id.to_string(),
    };
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem_bytes)
        .context("invalid GitHub App RSA private key PEM")?;
    jsonwebtoken::encode(&header, &claims, &key).context("failed to sign GitHub App RS256 JWT")
}

impl GitHubPoller {
    pub(super) fn token_refresh_lock(&self, cache_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .token_refresh_locks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.entry(cache_key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub(super) async fn invalidate_auth_token(&self, repo: &str) {
        let Some(app) = &self.config.app_auth else {
            return;
        };
        let cache_key = app
            .installation_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| repo.to_string());
        self.installation_tokens.write().await.remove(&cache_key);
    }

    pub(super) async fn resolve_auth_token(&self, repo: &str) -> Result<Option<String>> {
        validate_repo_slug(repo)?;
        let Some(app) = &self.config.app_auth else {
            return Ok(self.config.token.clone());
        };

        let cache_key = app
            .installation_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| repo.to_string());

        let now_ms = unix_now_ms();
        if let Some(cached) = self.installation_tokens.read().await.get(&cache_key)
            && now_ms < cached.expires_at_ms.saturating_sub(120_000)
        {
            return Ok(Some(cached.token.clone()));
        }

        // Singleflight per cache_key so concurrent polls do not stampede access_tokens.
        let refresh_lock = self.token_refresh_lock(&cache_key);
        let _refresh_guard = refresh_lock.lock().await;
        let now_ms = unix_now_ms();
        if let Some(cached) = self.installation_tokens.read().await.get(&cache_key)
            && now_ms < cached.expires_at_ms.saturating_sub(120_000)
        {
            return Ok(Some(cached.token.clone()));
        }

        let jwt = build_app_jwt(&app.app_id, &app.private_key_pem, now_ms / 1000)?;
        let api_base = self.config.api_base_url.trim_end_matches('/');

        let installation_id = match app.installation_id {
            Some(id) => id,
            None => {
                let inst_url = format!("{api_base}/repos/{repo}/installation");
                let resp = self
                    .http_client()?
                    .get(&inst_url)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .bearer_auth(&jwt)
                    .send()
                    .await
                    .context("GitHub API GET repo installation failed")?;
                let st = resp.status();
                let headers = resp.headers().clone();
                if !st.is_success() {
                    let raw_body = crate::http_util::read_capped_text(
                        resp,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default();
                    self.record_rate_limit_with_body(st, &headers, Some(&raw_body))
                        .await;
                    let body = self.sanitize_error(&raw_body, Some(&jwt));
                    anyhow::bail!(
                        "GitHub App installation lookup {inst_url} returned {st}: {body}"
                    );
                }
                self.record_rate_limit(st, &headers).await;
                let val: serde_json::Value = crate::http_util::read_capped_json(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await?;
                val.get("id")
                    .and_then(|v| v.as_u64())
                    .context("missing installation id in GitHub response")?
            }
        };

        let token_url = format!("{api_base}/app/installations/{installation_id}/access_tokens");
        let resp = self
            .http_client()?
            .post(&token_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&jwt)
            .send()
            .await
            .context("GitHub API POST installation access_tokens failed")?;
        let st = resp.status();
        let headers = resp.headers().clone();
        if !st.is_success() {
            let raw_body =
                crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default();
            self.record_rate_limit_with_body(st, &headers, Some(&raw_body))
                .await;
            let body = self.sanitize_error(&raw_body, Some(&jwt));
            anyhow::bail!("GitHub App access_tokens {token_url} returned {st}: {body}");
        }
        self.record_rate_limit(st, &headers).await;
        let val: serde_json::Value =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await?;
        let token = val
            .get("token")
            .and_then(|v| v.as_str())
            .context("missing token in GitHub App access_tokens response")?
            .to_string();
        let expires_at_ms = val
            .get("expires_at")
            .and_then(|v| v.as_str())
            .and_then(parse_rfc3339_utc_ms)
            .unwrap_or_else(|| unix_now_ms() + 55 * 60 * 1000);

        self.installation_tokens.write().await.insert(
            cache_key,
            CachedInstallationToken {
                token: token.clone(),
                expires_at_ms,
            },
        );

        Ok(Some(token))
    }

    pub(super) async fn resolve_auth_identity(
        &self,
        token: Option<&str>,
    ) -> Option<SumexBotIdentity> {
        if let Some(cached) = self.auth_identity.read().await.clone() {
            return Some(cached);
        }
        let api_base = self.config.api_base_url.trim_end_matches('/');
        if let Some(app) = &self.config.app_auth {
            let app_id_parsed = app.app_id.parse::<u64>().ok();
            if let Ok(jwt) = build_app_jwt(&app.app_id, &app.private_key_pem, unix_now_ms() / 1000)
                && let Ok(http) = self.http_client()
                && let Ok(resp) = http
                    .get(format!("{api_base}/app"))
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .bearer_auth(&jwt)
                    .send()
                    .await
            {
                self.record_rate_limit(resp.status(), resp.headers()).await;
                if resp.status() == StatusCode::OK
                    && let Ok(val) = crate::http_util::read_capped_json::<serde_json::Value>(
                        resp,
                        crate::http_util::MAX_API_RESPONSE_BYTES,
                    )
                    .await
                {
                    let mut logins = Vec::new();
                    if let Some(slug) = val
                        .get("slug")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let sl = slug.to_ascii_lowercase();
                        logins.push(format!("{sl}[bot]"));
                        logins.push(sl);
                    }
                    let id = SumexBotIdentity {
                        logins,
                        app_id: val.get("id").and_then(|v| v.as_u64()).or(app_id_parsed),
                    };
                    *self.auth_identity.write().await = Some(id.clone());
                    return Some(id);
                }
            }
            return Some(SumexBotIdentity {
                logins: Vec::new(),
                app_id: app_id_parsed,
            });
        }

        let tok = token?;
        let http = self.http_client().ok()?;
        if let Ok(resp) = http
            .get(format!("{api_base}/user"))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(tok)
            .send()
            .await
        {
            self.record_rate_limit(resp.status(), resp.headers()).await;
            if resp.status() == StatusCode::OK
                && let Ok(val) = crate::http_util::read_capped_json::<serde_json::Value>(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await
                && let Some(login) = val
                    .get("login")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let id = SumexBotIdentity {
                    logins: vec![login.to_ascii_lowercase()],
                    app_id: None,
                };
                *self.auth_identity.write().await = Some(id.clone());
                return Some(id);
            }
        }
        None
    }
}
