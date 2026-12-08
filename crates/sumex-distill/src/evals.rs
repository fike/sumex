use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sumex_core::EvalSpec;

#[derive(Debug, Clone)]
pub struct EvalConfig {
    /// OpenAI-compatible base URL (e.g. `http://127.0.0.1:8000/v1` for local vLLM/Ollama).
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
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
