use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use sumex_core::EvalSpec;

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
    http: reqwest::Client,
    config: EvalConfig,
}

impl EvalClient {
    pub fn new(config: EvalConfig) -> Self {
        Self {
            http: reqwest::Client::new(),
            config,
        }
    }

    /// Invokes an OpenAI-compatible `/chat/completions` endpoint as LLM-as-a-Judge.
    pub async fn run_eval(
        &self,
        spec: &EvalSpec,
        unified_diff: &str,
        step_summary_json: &str,
    ) -> Result<EvalVerdict> {
        let url = format!(
            "{}/chat/completions",
            self.config.base_url.trim_end_matches('/')
        );

        let system_prompt = "You are a strict CI/CD code review judge. Respond ONLY with a compact JSON object: {\"passed\": boolean, \"score\": number (0.0-1.0), \"reasoning\": string}.";
        let user_prompt = format!(
            "Rubric: {}\n\nStep Summary:\n{}\n\nPatch Diff:\n{}",
            spec.rubric,
            step_summary_json,
            &unified_diff[..unified_diff.len().min(8000)]
        );

        let body = serde_json::json!({
            "model": self.config.model,
            "temperature": 0.0,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt }
            ]
        });

        let mut req = self.http.post(&url).json(&body);
        if let Some(key) = &self.config.api_key {
            req = req.bearer_auth(key);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("failed to call LLM-as-a-Judge endpoint {url}"))?;
        let status = resp.status();
        let val: serde_json::Value = resp.json().await?;
        if !status.is_success() {
            anyhow::bail!("eval endpoint returned {status}: {val}");
        }

        let content = val
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("{}");

        let parsed: serde_json::Value = serde_json::from_str(content.trim()).unwrap_or_else(
            |_| serde_json::json!({ "passed": false, "score": 0.0, "reasoning": content }),
        );

        Ok(EvalVerdict {
            eval_id: spec.id.clone(),
            model: self.config.model.clone(),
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
}
