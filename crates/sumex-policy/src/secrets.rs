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
        Self::load_with_env(secrets_file, std::env::vars())
    }

    pub(crate) fn load_with_env(
        secrets_file: Option<&Path>,
        env_vars: impl IntoIterator<Item = (String, String)>,
    ) -> std::io::Result<Self> {
        let mut secrets = HashMap::new();

        if let Some(path) = secrets_file
            && path.exists()
        {
            let raw = std::fs::read_to_string(path)?;
            if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&raw) {
                secrets.extend(map);
            }
        }

        for (k, v) in env_vars {
            if let Some(name) = k.strip_prefix("SUMEX_SECRET_")
                && !name.is_empty()
                && !v.is_empty()
            {
                secrets.insert(name.to_string(), v);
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

    #[test]
    fn loads_secrets_from_json_and_env_and_redacts_bytes() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "sumex_policy_test_secrets_{}_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::write(&path, r#"{"DB_PASS":"db_secret_val_999"}"#).unwrap();

        let vault_from_load = SecretVault::load(Some(&path)).unwrap();
        assert_eq!(
            vault_from_load.redact_str("pw=db_secret_val_999"),
            "pw=[REDACTED_BY_SUMEX]"
        );

        let vault = SecretVault::load_with_env(
            Some(&path),
            [
                ("SUMEX_SECRET_API".into(), "env_secret_val_888".into()),
                ("SUMEX_SECRET_".into(), "ignored_empty_key".into()),
                ("SUMEX_SECRET_EMPTY".into(), "".into()),
                ("OTHER_VAR".into(), "not_loaded_secret".into()),
            ],
        )
        .unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(vault.redact_bytes(b"").is_empty());
        assert_eq!(
            vault.redact_bytes(b"db=db_secret_val_999 api=env_secret_val_888"),
            b"db=[REDACTED_BY_SUMEX] api=[REDACTED_BY_SUMEX]"
        );
        assert_eq!(
            vault.redact_bytes(b"ignored_empty_key not_loaded_secret"),
            b"ignored_empty_key not_loaded_secret"
        );
    }
}
