use regex::Regex;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::LazyLock;

const REDACTED_MARKER: &str = "[REDACTED_BY_SUMEX]";

/// Control Plane secret store (never stored inside user repositories).
/// Automatically redacts registered secret values and common credential patterns
/// from stdout/stderr before writing to CAS, distilling diagnostics, or posting to GitHub.
#[derive(Clone, Default)]
pub struct SecretVault {
    secrets: HashMap<String, String>,
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut keys: Vec<&str> = self.secrets.keys().map(String::as_str).collect();
        keys.sort_unstable();
        f.debug_struct("SecretVault")
            .field("secret_count", &self.secrets.len())
            .field("keys", &keys)
            .finish()
    }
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

        if let Some(path) = secrets_file {
            let raw = std::fs::read_to_string(path)?;
            let map: HashMap<String, String> = serde_json::from_str(&raw).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid secrets JSON in {}: {e}", path.display()),
                )
            })?;
            secrets.extend(map);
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
        static PEM_RE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            )
            .unwrap()
        });
        static GH_PAT_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").unwrap());
        static GH_TOK_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"gh[pousr]_[A-Za-z0-9_]{20,}").unwrap());
        static AWS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"AKIA[0-9A-Z]{16}").unwrap());
        static SK_RE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?:^|[^A-Za-z0-9_])(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})").unwrap()
        });

        let marker_spans: Vec<(usize, usize)> = input
            .match_indices(REDACTED_MARKER)
            .map(|(idx, _)| (idx, idx + REDACTED_MARKER.len()))
            .collect();
        let inside_marker = |s: usize, e: usize| -> bool {
            marker_spans.iter().any(|&(ms, me)| s >= ms && e <= me)
        };

        let mut ranges: Vec<(usize, usize)> = Vec::new();

        let mut vals: Vec<&str> = self
            .secrets
            .values()
            .map(String::as_str)
            .filter(|v| v.len() >= 4)
            .collect();
        if !vals.is_empty() {
            vals.sort_unstable_by_key(|v| std::cmp::Reverse(v.len()));
            let alternation = vals
                .into_iter()
                .map(regex::escape)
                .collect::<Vec<_>>()
                .join("|");
            if let Ok(re) = Regex::new(&alternation) {
                for m in re.find_iter(input) {
                    if !inside_marker(m.start(), m.end()) {
                        ranges.push((m.start(), m.end()));
                    }
                }
            }
        }

        for re in [&*PEM_RE, &*GH_PAT_RE, &*GH_TOK_RE, &*AWS_RE] {
            for m in re.find_iter(input) {
                ranges.push((m.start(), m.end()));
            }
        }
        for caps in SK_RE.captures_iter(input) {
            if let Some(m) = caps.get(1) {
                ranges.push((m.start(), m.end()));
            }
        }

        ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && start < last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }

        let mut out = String::with_capacity(input.len());
        let mut cursor = 0usize;
        for (start, end) in merged {
            out.push_str(&input[cursor..start]);
            out.push_str(REDACTED_MARKER);
            cursor = end;
        }
        out.push_str(&input[cursor..]);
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

    #[test]
    fn load_fails_closed_redacts_deterministically_and_debug_hides_values() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sumex_secrets_test_{}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Missing explicit secrets file must fail closed
        let missing = dir.join("missing.json");
        let err_missing = SecretVault::load_with_env(Some(&missing), std::iter::empty());
        assert!(err_missing.is_err());

        // 2. Unreadable directory path must fail closed
        let err_dir = SecretVault::load_with_env(Some(&dir), std::iter::empty());
        assert!(err_dir.is_err());

        // 3. Invalid JSON file must fail closed
        let bad_json = dir.join("bad.json");
        std::fs::write(&bad_json, "{not-valid-json").unwrap();
        let err_json = SecretVault::load_with_env(Some(&bad_json), std::iter::empty());
        assert_eq!(
            err_json.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        let _ = std::fs::remove_dir_all(&dir);

        // 4. Overlapping secrets longest-first + no re-redaction of `[REDACTED_BY_SUMEX]` + Debug redaction
        let mut vault = SecretVault::new();
        vault.insert("S1", "tok_s");
        vault.insert("S2", "tok_se");
        vault.insert("S3", "tok_sec");
        vault.insert("S4", "tok_secr");
        vault.insert("S5", "tok_secre");
        vault.insert("S6", "tok_secret");
        vault.insert("S7", "tok_secret_prod_extra");
        vault.insert("KEYWORD", "SUMEX");
        vault.insert("MARKER_PREFIX", "[REDACTED");
        vault.insert("MARKER_SUFFIX", "SUMEX]");
        vault.insert("INNER", "FODNN7");
        vault.insert("ADJ_A", "aaaa1111");
        vault.insert("ADJ_B", "bbbb2222");
        vault.insert("REGEX_META", "p@ss[w]ord+(1)$");
        vault.insert("TINY", "xyz"); // < 4 chars ignored

        let dbg = format!("{vault:?}");
        assert!(dbg.contains("SecretVault"));
        assert!(dbg.contains("S7"));
        assert!(!dbg.contains("tok_secret_prod_extra"));
        assert!(!dbg.contains("tok_secret"));

        assert_eq!(
            vault.redact_str("k=tok_secret_prod_extra p@ss[w]ord+(1)$"),
            "k=[REDACTED_BY_SUMEX] [REDACTED_BY_SUMEX]"
        );
        assert_eq!(
            vault.redact_str("pre [REDACTED_BY_SUMEX] SUMEX post"),
            "pre [REDACTED_BY_SUMEX] [REDACTED_BY_SUMEX] post"
        );
        assert_eq!(
            vault.redact_str("aaaa1111bbbb2222"),
            "[REDACTED_BY_SUMEX][REDACTED_BY_SUMEX]"
        );
        assert_eq!(vault.redact_str("xyz"), "xyz");

        // 5. PEM blocks, github_pat_, gho_, AKIA overlapping inner secret, and boundary-checked sk-
        let pem = format!(
            "-----BEGIN {}PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQE\n-----END {}PRIVATE KEY-----",
            "ENCRYPTED ", "ENCRYPTED "
        );
        let gh_pat = format!("{}{}", "github_pat_", "11AAAA_bbbbCCCCdddd123456");
        let gho = format!("{}{}", "gho_", "1234567890abcdefghij1234");
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let sk_proj = format!("{}{}", "sk-proj-", "abc_def-1234567890abcdef");
        let sk_ant = format!("{}{}", "sk-ant-", "api03_xyz-1234567890abcdef");
        let sk_plain = format!("{}{}", "sk-", "1234567890abcdefghij1234");

        let benign_pkg = format!("{}{}-{}", "fla", "sk", "sqlalchemyextensions1234567890");
        let input = format!(
            "pem={pem} pat={gh_pat} o={gho} aws={aws} p={sk_proj} a={sk_ant} {sk_plain}=ok {benign_pkg}"
        );
        let redacted = vault.redact_str(&input);
        assert_eq!(
            redacted,
            format!(
                "pem=[REDACTED_BY_SUMEX] pat=[REDACTED_BY_SUMEX] o=[REDACTED_BY_SUMEX] aws=[REDACTED_BY_SUMEX] p=[REDACTED_BY_SUMEX] a=[REDACTED_BY_SUMEX] [REDACTED_BY_SUMEX]=ok {benign_pkg}"
            )
        );
    }
}
