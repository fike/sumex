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

/// Mints a short-lived GitHub App installation access token restricted strictly to `repo`
/// (`owner/name`) with `permissions: {"contents": "write"}`.
pub(crate) async fn mint_scoped_release_token(
    client: &reqwest::Client,
    api_base_url: &str,
    app: &GitHubAppAuth,
    repo: &str,
) -> Result<String> {
    validate_repo_slug(repo)?;
    let (_, repo_name) = repo
        .split_once('/')
        .context("repository slug must be in owner/name format")?;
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
        .json(&serde_json::json!({
            "repositories": [repo_name],
            "permissions": {
                "contents": "write"
            }
        }))
        .send()
        .await
        .context("GitHub API POST scoped release access_tokens failed")?;
    let st = resp.status();
    if !st.is_success() {
        let raw_body =
            crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
        let body = raw_body.replace(&jwt, "[REDACTED]");
        if matches!(st, StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY) {
            anyhow::bail!(
                "GitHub App installation {installation_id} lacks `contents: write` permission for {repo} (status {st}): {body}"
            );
        }
        anyhow::bail!("GitHub App scoped release access_tokens {token_url} returned {st}: {body}");
    }
    let val: serde_json::Value =
        crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES).await?;
    val.get("token")
        .and_then(|v| v.as_str())
        .filter(|t| !t.trim().is_empty())
        .map(ToString::to_string)
        .context("missing token in GitHub App scoped release access_tokens response")
}

/// Immediately revokes a GitHub App installation access token (`DELETE /installation/token`).
/// Treats `2xx` and `401` (already expired/revoked) as success and scrubs `token` from errors.
pub(crate) async fn revoke_installation_token(
    client: &reqwest::Client,
    api_base_url: &str,
    token: &str,
) -> Result<()> {
    let api_base = api_base_url.trim_end_matches('/');
    let url = format!("{api_base}/installation/token");
    let resp = client
        .delete(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .bearer_auth(token)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "GitHub API DELETE /installation/token failed: {}",
                e.to_string().replace(token, "[REDACTED]")
            )
        })?;
    let st = resp.status();
    if st.is_success() || st == StatusCode::UNAUTHORIZED {
        return Ok(());
    }
    let raw_body = crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
        .await
        .unwrap_or_default();
    let body = raw_body.replace(token, "[REDACTED]");
    anyhow::bail!("GitHub API DELETE /installation/token returned {st}: {body}");
}

/// Production [`crate::engine::ReleaseTokenProvider`] minting short-lived single-repo
/// `contents: write` installation tokens via a configured GitHub App.
pub struct GitHubAppReleaseTokenProvider {
    client: reqwest::Client,
    api_base_url: String,
    app: GitHubAppAuth,
}

impl GitHubAppReleaseTokenProvider {
    pub fn try_new(api_base_url: impl Into<String>, app: GitHubAppAuth) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(super::api::SUMEX_GITHUB_USER_AGENT)
            .connect_timeout(crate::http_util::DEFAULT_HTTP_CONNECT_TIMEOUT)
            .timeout(crate::http_util::DEFAULT_HTTP_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("build GitHub release token reqwest client")?;
        Ok(Self {
            client,
            api_base_url: api_base_url.into(),
            app,
        })
    }
}

#[async_trait::async_trait]
impl crate::engine::ReleaseTokenProvider for GitHubAppReleaseTokenProvider {
    async fn mint_release_token(&self, repo: &str) -> Result<String> {
        mint_scoped_release_token(&self.client, &self.api_base_url, &self.app, repo).await
    }

    async fn revoke_release_token(&self, token: &str) {
        if let Err(err) = revoke_installation_token(&self.client, &self.api_base_url, token).await {
            tracing::warn!(error = %err, "failed revoking ephemeral GitHub release token");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ReleaseTokenProvider;
    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode as AxumStatus},
        routing::{delete, get, post},
    };
    use std::sync::Mutex;

    fn test_rsa_pem() -> Vec<u8> {
        let out = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(out.status.success(), "openssl failed");
        out.stdout
    }

    #[tokio::test]
    async fn issue_482_scoped_release_token_mints_verifies_payload_handles_403_and_revokes() {
        #[derive(Default)]
        struct MockState {
            status_override: Option<AxumStatus>,
            last_access_body: Option<serde_json::Value>,
            revoked_auth: Option<String>,
            returned_token: String,
        }

        let synthetic_tok = format!("ghs_{}", "z".repeat(36));
        let st = Arc::new(Mutex::new(MockState {
            returned_token: synthetic_tok.clone(),
            ..Default::default()
        }));

        let app = Router::new()
            .route(
                "/repos/fike/uirapia/installation",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    let jwt = auth.strip_prefix("Bearer ").expect("Bearer JWT required");
                    let payload_b64 = jwt.split('.').nth(1).expect("JWT payload segment");
                    let payload = base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        payload_b64,
                    )
                    .expect("valid base64url JWT payload");
                    let claims: GitHubAppJwtClaims =
                        serde_json::from_slice(&payload).expect("valid JWT claims");
                    let now_secs = unix_now_ms() / 1000;
                    assert!(
                        claims.iat <= now_secs && claims.iat + 180 >= now_secs,
                        "JWT iat out of bounds: iat={} now_secs={now_secs}",
                        claims.iat
                    );
                    assert!(
                        claims.exp > now_secs && claims.exp <= now_secs + 700,
                        "JWT exp out of bounds: exp={} now_secs={now_secs}",
                        claims.exp
                    );
                    Json(serde_json::json!({ "id": 77 }))
                }),
            )
            .route(
                "/app/installations/77/access_tokens",
                post(
                    |State(st): State<Arc<Mutex<MockState>>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let mut g = st.lock().unwrap();
                        g.last_access_body = Some(body);
                        if let Some(code) = g.status_override {
                            return (code, Json(serde_json::json!({ "message": "denied" })));
                        }
                        (
                            AxumStatus::CREATED,
                            Json(serde_json::json!({ "token": g.returned_token })),
                        )
                    },
                ),
            )
            .route(
                "/installation/token",
                delete(
                    |State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        st.lock().unwrap().revoked_auth = auth;
                        AxumStatus::NO_CONTENT
                    },
                ),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let provider = GitHubAppReleaseTokenProvider::try_new(
            format!("http://{addr}"),
            GitHubAppAuth {
                app_id: "6122464".into(),
                private_key_pem: test_rsa_pem(),
                installation_id: None,
            },
        )
        .unwrap();

        let tok = provider.mint_release_token("fike/uirapia").await.unwrap();
        assert_eq!(tok, synthetic_tok);
        assert_eq!(
            st.lock().unwrap().last_access_body,
            Some(serde_json::json!({
                "repositories": ["uirapia"],
                "permissions": { "contents": "write" }
            }))
        );

        provider.revoke_release_token(&tok).await;
        assert_eq!(
            st.lock().unwrap().revoked_auth.as_deref(),
            Some(format!("Bearer {synthetic_tok}").as_str())
        );

        // 403 / 422 must report actionable contents: write hint.
        for code in [AxumStatus::FORBIDDEN, AxumStatus::UNPROCESSABLE_ENTITY] {
            st.lock().unwrap().status_override = Some(code);
            let err = provider
                .mint_release_token("fike/uirapia")
                .await
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("contents: write")
                    && err.contains("77")
                    && err.contains("fike/uirapia"),
                "unexpected error: {err}"
            );
        }

        // Invalid repo slug rejected before HTTP call.
        assert!(provider.mint_release_token("../evil").await.is_err());

        // 401 on DELETE /installation/token is treated as already revoked (Ok).
        let unauth_app = Router::new().route(
            "/installation/token",
            delete(|| async { AxumStatus::UNAUTHORIZED }),
        );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l2, unauth_app).await;
        });
        let http = reqwest::Client::new();
        assert!(
            revoke_installation_token(&http, &format!("http://{a2}"), &synthetic_tok)
                .await
                .is_ok()
        );

        // 500 on DELETE /installation/token scrubs token from error message.
        let err_app = Router::new().route(
            "/installation/token",
            delete(move || {
                let leak = synthetic_tok.clone();
                async move { (AxumStatus::INTERNAL_SERVER_ERROR, format!("boom {leak}")) }
            }),
        );
        let l3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a3 = l3.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l3, err_app).await;
        });
        let del_tok = format!("ghs_{}", "z".repeat(36));
        let rev_err = revoke_installation_token(&http, &format!("http://{a3}"), &del_tok)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !rev_err.contains(&del_tok),
            "token leaked in error: {rev_err}"
        );
        assert!(rev_err.contains("[REDACTED]"));
    }
}
