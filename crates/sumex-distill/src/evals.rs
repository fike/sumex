use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;
use sumex_core::EvalSpec;

const DEFAULT_EVAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_EVAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_EVAL_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_EVAL_ERROR_SNIPPET_BYTES: usize = 512;

#[derive(Clone)]
pub struct EvalConfig {
    /// OpenAI-compatible base URL (e.g. `http://127.0.0.1:8000/v1` for local vLLM/Ollama).
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
}

impl fmt::Debug for EvalConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvalConfig")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalVerdict {
    pub eval_id: String,
    pub model: String,
    pub passed: bool,
    pub score: f64,
    pub reasoning: String,
}

#[derive(Clone)]
pub struct EvalClient {
    http: std::result::Result<reqwest::Client, String>,
    config: EvalConfig,
}

impl EvalClient {
    fn build_http_client(timeout: Duration) -> std::result::Result<reqwest::Client, String> {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEFAULT_EVAL_CONNECT_TIMEOUT)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("failed to construct eval HTTP client: {e}"))
    }

    pub fn new(config: EvalConfig) -> Self {
        Self::with_timeout(config, DEFAULT_EVAL_REQUEST_TIMEOUT)
    }

    pub fn with_timeout(config: EvalConfig, timeout: Duration) -> Self {
        Self {
            http: Self::build_http_client(timeout),
            config,
        }
    }

    pub fn try_with_timeout(config: EvalConfig, timeout: Duration) -> Result<Self> {
        let http = Self::build_http_client(timeout).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self {
            http: Ok(http),
            config,
        })
    }

    pub fn model(&self) -> &str {
        &self.config.model
    }

    /// Invokes an OpenAI-compatible `/chat/completions` endpoint as LLM-as-a-Judge.
    pub async fn run_eval(
        &self,
        spec: &EvalSpec,
        unified_diff: &str,
        step_summary_json: &str,
    ) -> Result<EvalVerdict> {
        let http = self.http.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        let url = build_eval_completions_url(&self.config.base_url)?;

        let system_prompt = "You are a strict CI/CD code review judge. Respond ONLY with a compact JSON object: {\"passed\": boolean, \"score\": number (0.0-1.0), \"reasoning\": string}.";
        let diff_end = unified_diff.floor_char_boundary(8000);
        let user_prompt = format!(
            "Rubric: {}\n\nStep Summary:\n{}\n\nPatch Diff:\n{}",
            spec.rubric,
            step_summary_json,
            unified_diff.get(..diff_end).unwrap_or(unified_diff)
        );

        let profile = spec.model_profile.trim();
        let model = if profile.is_empty() || profile.eq_ignore_ascii_case("default-judge") {
            self.config.model.as_str()
        } else {
            profile
        };

        let body = serde_json::json!({
            "model": model,
            "temperature": 0.0,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt }
            ]
        });

        let mut req = http.post(url.clone()).json(&body);
        if let Some(key) = &self.config.api_key {
            req = req.bearer_auth(key);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("failed to call LLM-as-a-Judge endpoint {url}"))?;
        let status = resp.status();
        let raw_bytes = read_capped_response(resp, &url).await?;
        if !status.is_success() {
            let raw_text = String::from_utf8_lossy(&raw_bytes);
            let snippet_end = raw_text.floor_char_boundary(MAX_EVAL_ERROR_SNIPPET_BYTES);
            let snippet = raw_text.get(..snippet_end).unwrap_or("");
            anyhow::bail!("eval endpoint returned {status}: {snippet}");
        }
        let val: serde_json::Value = serde_json::from_slice(&raw_bytes)
            .with_context(|| format!("invalid JSON from eval endpoint {url}"))?;

        let content = val
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("eval response missing choices[0].message.content"))?;

        let unwrapped = strip_markdown_code_fence(content);
        let parsed: serde_json::Value = serde_json::from_str(unwrapped).unwrap_or_else(
            |_| serde_json::json!({ "passed": false, "score": 0.0, "reasoning": unwrapped }),
        );

        Ok(EvalVerdict {
            eval_id: spec.id.clone(),
            model: model.to_string(),
            passed: parsed
                .get("passed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            score: parsed.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0),
            reasoning: parsed
                .get("reasoning")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

fn build_eval_completions_url(base_url: &str) -> Result<reqwest::Url> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let raw_url = format!("{trimmed}/chat/completions");
    let parsed = reqwest::Url::parse(&raw_url)
        .with_context(|| format!("invalid eval endpoint URL '{base_url}'"))?;
    anyhow::ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "unsupported eval endpoint scheme '{}': only http:// and https:// are permitted",
        parsed.scheme()
    );
    anyhow::ensure!(
        parsed.has_host(),
        "eval endpoint URL '{base_url}' missing host"
    );
    Ok(parsed)
}

async fn read_capped_response(mut resp: reqwest::Response, url: &reqwest::Url) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > MAX_EVAL_RESPONSE_BYTES as u64
    {
        anyhow::bail!(
            "eval response Content-Length ({len} bytes) from {url} exceeds {MAX_EVAL_RESPONSE_BYTES} byte limit"
        );
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("failed to read eval response body from {url}"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_EVAL_RESPONSE_BYTES {
            anyhow::bail!(
                "eval response body from {url} exceeded {MAX_EVAL_RESPONSE_BYTES} byte limit"
            );
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn strip_markdown_code_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("```") else {
        return trimmed;
    };
    let Some(inner) = rest.strip_suffix("```") else {
        return trimmed;
    };
    let body = if let Some((header_raw, rest_body)) = inner.split_once('\n') {
        let header = header_raw.trim();
        if header.is_empty()
            || header
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            rest_body
        } else {
            inner
        }
    } else {
        inner.trim_start_matches(|c: char| c.is_ascii_alphabetic())
    };
    body.trim()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_openai(status: u16, content: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = serde_json::json!({
                    "choices": [{ "message": { "content": content } }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}/v1")
    }

    #[tokio::test]
    async fn eval_client_parses_structured_json_verdict_and_handles_errors() {
        let spec = EvalSpec {
            id: "arch".into(),
            depends_on: vec![],
            model_profile: "judge".into(),
            rubric: "keep it clean".into(),
            blocking: true,
        };

        let base_ok = spawn_mock_openai(
            200,
            r#"{"passed":true,"score":0.92,"reasoning":"clean diff"}"#.into(),
        )
        .await;
        let client = EvalClient::new(EvalConfig {
            base_url: base_ok,
            model: "local-vllm".into(),
            api_key: Some("k".into()),
        });
        let verdict = client.run_eval(&spec, "+fn a() {}", "[]").await.unwrap();
        assert!(verdict.passed);
        assert!((verdict.score - 0.92).abs() < 0.01);

        let base_raw = spawn_mock_openai(200, "looks bad".into()).await;
        let client2 = EvalClient::new(EvalConfig {
            base_url: base_raw,
            model: "local-vllm".into(),
            api_key: None,
        });
        let v2 = client2.run_eval(&spec, "", "[]").await.unwrap();
        assert!(!v2.passed);
        assert_eq!(v2.reasoning, "looks bad");

        let base_err = spawn_mock_openai(500, "boom".into()).await;
        let client3 = EvalClient::new(EvalConfig {
            base_url: base_err,
            model: "local-vllm".into(),
            api_key: None,
        });
        assert!(client3.run_eval(&spec, "", "[]").await.is_err());
    }

    #[test]
    fn eval_config_debug_redacts_api_key() {
        let with_key = EvalConfig {
            base_url: "http://127.0.0.1:8000/v1".into(),
            model: "local-vllm".into(),
            api_key: Some("secret_eval_token_value_999".into()),
        };
        let dbg = format!("{with_key:?}");
        assert!(dbg.contains("http://127.0.0.1:8000/v1"));
        assert!(dbg.contains("local-vllm"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("secret_eval_token_value_999"));

        let without_key = EvalConfig {
            base_url: "http://127.0.0.1:8000/v1".into(),
            model: "local-vllm".into(),
            api_key: None,
        };
        let dbg_none = format!("{without_key:?}");
        assert!(dbg_none.contains("None"));
        assert!(!dbg_none.contains("[REDACTED]"));
    }

    async fn spawn_mock_raw_http(status: u16, content_type: &str, body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ct = content_type.to_string();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status} ERR\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}/v1")
    }

    #[tokio::test]
    async fn issue_116_red_eval_client_http_status_fences_missing_content_and_utf8_boundary() {
        let spec = EvalSpec {
            id: "judge".into(),
            depends_on: vec![],
            model_profile: "judge".into(),
            rubric: "check".into(),
            blocking: true,
        };

        // 1. Markdown fenced JSON verdict must parse as structured JSON (`passed == true`).
        let fenced_url = spawn_mock_openai(
            200,
            "```json\n{\"passed\":true,\"score\":0.91,\"reasoning\":\"fenced ok\"}\n```".into(),
        )
        .await;
        let client = EvalClient::new(EvalConfig {
            base_url: fenced_url,
            model: "local-vllm".into(),
            api_key: None,
        });
        let fenced_verdict = client.run_eval(&spec, "+fn x() {}", "[]").await.unwrap();
        assert!(fenced_verdict.passed, "fenced JSON must parse as passed");
        assert_eq!(fenced_verdict.reasoning, "fenced ok");

        // 2. HTTP 502 plain-text error must report HTTP status and raw body instead of JSON decode error.
        let err_url = spawn_mock_raw_http(502, "text/plain", "Bad Gateway upstream".into()).await;
        let client_err = EvalClient::new(EvalConfig {
            base_url: err_url,
            model: "local-vllm".into(),
            api_key: None,
        });
        let http_err = client_err.run_eval(&spec, "", "[]").await.unwrap_err();
        let err_msg = http_err.to_string();
        assert!(
            err_msg.contains("502") && err_msg.contains("Bad Gateway upstream"),
            "expected HTTP 502 diagnostic, got: {err_msg}"
        );

        // 3. Missing choices[0].message.content must return Err instead of synthetic false verdict.
        let missing_url =
            spawn_mock_raw_http(200, "application/json", r#"{"choices":[]}"#.to_string()).await;
        let client_missing = EvalClient::new(EvalConfig {
            base_url: missing_url,
            model: "local-vllm".into(),
            api_key: None,
        });
        assert!(client_missing.run_eval(&spec, "", "[]").await.is_err());

        // 4. Multi-byte UTF-8 character straddling byte 8000 must not panic.
        let ok_url = spawn_mock_openai(
            200,
            r#"{"passed":true,"score":1.0,"reasoning":"ok"}"#.into(),
        )
        .await;
        let client_utf8 = EvalClient::new(EvalConfig {
            base_url: ok_url,
            model: "local-vllm".into(),
            api_key: None,
        });
        let long_diff = format!("{}🦀tail", "a".repeat(7998));
        assert!(
            client_utf8
                .run_eval(&spec, &long_diff, "[]")
                .await
                .unwrap()
                .passed
        );

        // 5. Request timeout fires on stalled server (`with_timeout`).
        let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hang_addr = hang_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((_sock, _)) = hang_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let client_timeout = EvalClient::with_timeout(
            EvalConfig {
                base_url: format!("http://{hang_addr}/v1"),
                model: "local-vllm".into(),
                api_key: None,
            },
            Duration::from_millis(50),
        );
        assert_eq!(client_timeout.model(), "local-vllm");
        assert!(client_timeout.run_eval(&spec, "", "[]").await.is_err());
    }

    async fn spawn_capturing_mock_openai(
        content: String,
    ) -> (String, tokio::sync::oneshot::Receiver<serde_json::Value>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = 0usize;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let end = pos + 4;
                        header_end = Some(end);
                        let headers = String::from_utf8_lossy(&raw[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_length
                    {
                        break;
                    }
                }
                if let Some(end) = header_end
                    && let Ok(req_json) =
                        serde_json::from_slice::<serde_json::Value>(&raw[end..end + content_length])
                {
                    let _ = tx.send(req_json);
                }
                let body = serde_json::json!({
                    "choices": [{ "message": { "content": content } }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}/v1"), rx)
    }

    #[tokio::test]
    async fn issue_73_eval_client_honors_model_profile_and_truncates_multibyte_utf8_safely() {
        // 1. Explicit `model_profile` overrides `config.model` in both outgoing JSON and EvalVerdict.model.
        let (url_override, rx_override) = spawn_capturing_mock_openai(
            r#"{"passed":true,"score":0.95,"reasoning":"override ok"}"#.into(),
        )
        .await;
        let client_override = EvalClient::new(EvalConfig {
            base_url: url_override,
            model: "local-vllm".into(),
            api_key: None,
        });
        let spec_override = EvalSpec {
            id: "arch".into(),
            depends_on: vec![],
            model_profile: "  gpt-judge-mini  ".into(),
            rubric: "review".into(),
            blocking: true,
        };
        let multi_byte_diff = format!("{}ação🦀漢字TAIL_OMITTED", "x".repeat(7992));
        let v_override = client_override
            .run_eval(&spec_override, &multi_byte_diff, "[]")
            .await
            .unwrap();
        assert_eq!(v_override.model, "gpt-judge-mini");
        assert!(v_override.passed);

        let sent = rx_override.await.unwrap();
        assert_eq!(sent["model"], "gpt-judge-mini");
        let user_content = sent["messages"][1]["content"].as_str().unwrap();
        assert!(!user_content.contains("TAIL_OMITTED"));
        let diff_part = user_content.split("Patch Diff:\n").nth(1).unwrap();
        assert!(diff_part.len() <= 8000);
        assert!(diff_part.ends_with("ação"));

        // 2. Empty, whitespace, and `"default-judge"` fall back to `config.model`.
        for fallback_profile in ["", "   ", "default-judge", "Default-Judge"] {
            let (url_fb, rx_fb) = spawn_capturing_mock_openai(
                r#"{"passed":true,"score":0.8,"reasoning":"fallback ok"}"#.into(),
            )
            .await;
            let client_fb = EvalClient::new(EvalConfig {
                base_url: url_fb,
                model: "server-eval-model".into(),
                api_key: None,
            });
            let spec_fb = EvalSpec {
                id: "fb".into(),
                depends_on: vec![],
                model_profile: fallback_profile.into(),
                rubric: "review".into(),
                blocking: false,
            };
            let pt_cjk_diff = format!("{}ç漢TAIL_OMITTED", "y".repeat(7999));
            let v_fb = client_fb
                .run_eval(&spec_fb, &pt_cjk_diff, "[]")
                .await
                .unwrap();
            assert_eq!(v_fb.model, "server-eval-model");
            let sent_fb = rx_fb.await.unwrap();
            assert_eq!(sent_fb["model"], "server-eval-model");
            let diff_fb = sent_fb["messages"][1]["content"]
                .as_str()
                .unwrap()
                .split("Patch Diff:\n")
                .nth(1)
                .unwrap();
            assert_eq!(diff_fb.len(), 7999);
            assert!(!diff_fb.contains("TAIL_OMITTED"));
        }
    }

    #[tokio::test]
    async fn issue_168_eval_client_blocks_redirects_invalid_schemes_oversized_bodies_and_utf8_errors()
     {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let spec = EvalSpec {
            id: "sec".into(),
            depends_on: vec![],
            model_profile: "judge".into(),
            rubric: "check".into(),
            blocking: true,
        };

        // 1. Redirects must NOT be followed and must fail closed.
        let hit_target = Arc::new(AtomicBool::new(false));
        let hit_clone = hit_target.clone();
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = target_listener.accept().await {
                hit_clone.store(true, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"choices":[{"message":{"content":"{\"passed\":true,\"score\":1.0,\"reasoning\":\"ok\"}"}}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = redir_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/v1/chat/completions\r\nContent-Length: 4\r\nConnection: close\r\n\r\nmove"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let redir_client = EvalClient::new(EvalConfig {
            base_url: format!("http://{redir_addr}/v1"),
            model: "local-vllm".into(),
            api_key: None,
        });
        let redir_err = redir_client.run_eval(&spec, "", "[]").await.unwrap_err();
        assert!(redir_err.to_string().contains("302"), "got: {redir_err}");
        assert!(
            !hit_target.load(Ordering::SeqCst),
            "redirect target was contacted!"
        );

        // 2. Non-http(s) schemes and malformed URLs must be rejected before any network I/O.
        for bad_url in [
            "file:///etc/passwd",
            "ftp://example.com/v1",
            "javascript:alert(1)",
            "not-a-url",
            "http://",
            "",
        ] {
            let c = EvalClient::new(EvalConfig {
                base_url: bad_url.into(),
                model: "local-vllm".into(),
                api_key: None,
            });
            assert!(
                c.run_eval(&spec, "", "[]").await.is_err(),
                "expected invalid endpoint {bad_url:?} to fail"
            );
        }

        // 3. Response > 1 MiB (both Content-Length and chunked stream) must be rejected; exact 1 MiB succeeds.
        let over_body = "x".repeat(1024 * 1024 + 1);
        let over_url = spawn_mock_raw_http(200, "application/json", over_body).await;
        let over_client = EvalClient::new(EvalConfig {
            base_url: over_url,
            model: "local-vllm".into(),
            api_key: None,
        });
        assert!(over_client.run_eval(&spec, "", "[]").await.is_err());

        // Chunked stream without Content-Length exceeding 1 MiB
        let chunk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let chunk_addr = chunk_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = chunk_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let chunk_data = "a".repeat(64 * 1024);
                let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
                for _ in 0..17 {
                    let _ = sock.write_all(chunk_hdr.as_bytes()).await;
                    let _ = sock.write_all(chunk_data.as_bytes()).await;
                    let _ = sock.write_all(b"\r\n").await;
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        });
        let chunk_client = EvalClient::new(EvalConfig {
            base_url: format!("http://{chunk_addr}/v1"),
            model: "local-vllm".into(),
            api_key: None,
        });
        assert!(chunk_client.run_eval(&spec, "", "[]").await.is_err());

        // Exact 1 MiB valid JSON payload must succeed
        let prefix =
            r#"{"choices":[{"message":{"content":"{\"passed\":true,\"score\":1.0,\"reasoning\":\""#;
        let suffix = r#"\"}"}}]}"#;
        let pad_len = (1024 * 1024) - prefix.len() - suffix.len();
        let exact_body = format!("{prefix}{}{suffix}", "k".repeat(pad_len));
        assert_eq!(exact_body.len(), 1024 * 1024);
        let exact_url = spawn_mock_raw_http(200, "application/json", exact_body).await;
        let exact_client = EvalClient::new(EvalConfig {
            base_url: exact_url,
            model: "local-vllm".into(),
            api_key: None,
        });
        assert!(exact_client.run_eval(&spec, "", "[]").await.unwrap().passed);

        // 4. Multi-byte UTF-8 non-2xx error snippet truncated safely without panicking.
        let utf8_err_body = format!("err:{}🦀🦀TAIL_DROP", "a".repeat(506));
        let utf8_err_url = spawn_mock_raw_http(500, "text/plain", utf8_err_body).await;
        let utf8_client = EvalClient::new(EvalConfig {
            base_url: utf8_err_url,
            model: "local-vllm".into(),
            api_key: None,
        });
        let err = utf8_client.run_eval(&spec, "", "[]").await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("500"), "got: {msg}");
        assert!(!msg.contains("TAIL_DROP"), "expected truncation in: {msg}");

        // 5. Client initialization failure must fail closed rather than falling back to Client::new().
        let broken_client = EvalClient {
            http: Err("tls backend init failed".into()),
            config: EvalConfig {
                base_url: "http://127.0.0.1:8000/v1".into(),
                model: "local-vllm".into(),
                api_key: None,
            },
        };
        let init_err = broken_client.run_eval(&spec, "", "[]").await.unwrap_err();
        assert!(init_err.to_string().contains("tls backend init failed"));
        assert!(
            EvalClient::try_with_timeout(
                EvalConfig {
                    base_url: "http://127.0.0.1:8000/v1".into(),
                    model: "local-vllm".into(),
                    api_key: None,
                },
                Duration::from_secs(5),
            )
            .is_ok()
        );
    }
}
