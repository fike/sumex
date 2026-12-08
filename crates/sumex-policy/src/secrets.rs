use regex::Regex;
use std::collections::HashMap;
use std::path::Path;

/// Control Plane secret store (never stored inside user repositories).
/// Automatically redacts registered secret values and common credential patterns
/// from stdout/stderr before writing to CAS, distilling diagnostics, or posting to GitHub.
#[derive(Debug, Clone, Default)]
pub struct SecretVault {
    secrets: HashMap<String, String>,
}

impl SecretVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads secrets from an optional JSON file (`{"NAME": "VALUE"}`) plus any
    /// `SUMEX_SECRET_*` environment variables on the Control Plane host.
    pub fn load(secrets_file: Option<&Path>) -> std::io::Result<Self> {
        let mut secrets = HashMap::new();

        if let Some(path) = secrets_file {
            if path.exists() {
                let raw = std::fs::read_to_string(path)?;
                if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&raw) {
                    secrets.extend(map);
                }
            }
        }

        for (k, v) in std::env::vars() {
            if let Some(name) = k.strip_prefix("SUMEX_SECRET_") {
                if !name.is_empty() && !v.is_empty() {
                    secrets.insert(name.to_string(), v);
                }
            }
        }

        Ok(Self { secrets })
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.secrets.insert(key.into(), value.into());
    }

    /// Scrubs all known secret values + common token formats from UTF-8 text.
    pub fn redact_str(&self, input: &str) -> String {
        let mut out = input.to_string();
        for val in self.secrets.values() {
            if val.len() >= 4 {
                out = out.replace(val, "[REDACTED_BY_SUMEX]");
            }
        }
        let patterns = [
            r"gh[pousr]_[A-Za-z0-9_]{20,}",
            r"AKIA[0-9A-Z]{16}",
            r"sk-[A-Za-z0-9]{20,}",
        ];
        for pat in patterns {
            if let Ok(re) = Regex::new(pat) {
                out = re.replace_all(&out, "[REDACTED_BY_SUMEX]").to_string();
            }
        }
        out
    }

    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        if input.is_empty() {
            return Vec::new();
        }
        self.redact_str(&String::from_utf8_lossy(input))
            .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_registered_secrets_and_token_patterns() {
        let mut vault = SecretVault::new();
        vault.insert("DEPLOY_TOKEN", "super_secret_value_123");

        let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz1234567890");
        let log = format!("using super_secret_value_123 and token {fake_gh} done");
        let cleaned = vault.redact_str(&log);

        assert!(!cleaned.contains("super_secret_value_123"));
        assert!(!cleaned.contains(&fake_gh));
        assert_eq!(
            cleaned,
            "using [REDACTED_BY_SUMEX] and token [REDACTED_BY_SUMEX] done"
        );
    }
}
