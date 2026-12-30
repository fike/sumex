// SPDX-License-Identifier: Apache-2.0

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexSet};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{LazyLock, OnceLock};
use zeroize::Zeroizing;

const REDACTED_MARKER: &str = "[REDACTED_BY_SUMEX]";

const PEM_PATTERN: &str = r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----(?:[\s\S]*?-----END (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|(?:(?:\\[rn]|[ \t\r\n])*(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash):[^\r\n\\]*|[A-Za-z0-9+/=,:.-]+))*)";
const GH_PAT_PATTERN: &str = r"github_pat_[A-Za-z0-9_]{20,}";
const GH_TOK_PATTERN: &str = r"gh[pousr]_[A-Za-z0-9_]{20,}";
const AWS_PATTERN: &str = r"(?:AKIA|ASIA)[0-9A-Z]{16}";
const OTHER_TOK_PATTERN: &str = r"(?:xox[baprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36})";
const SK_PATTERN: &str = r"(?:^|[^A-Za-z0-9])(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})";

/// Memory-zeroizing, redact-on-display wrapper for sensitive credential values.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps a secret string value so memory is wiped when dropped.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Exposes the underlying plaintext secret slice strictly at trusted use sites.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns the byte length of the wrapped secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when the wrapped secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

/// Control Plane secret store (never stored inside user repositories).
/// Automatically redacts registered secret values and common credential patterns
/// from stdout/stderr before writing to CAS, distilling diagnostics, or posting to GitHub.
#[derive(Clone, Default)]
pub struct SecretVault {
    secrets: HashMap<String, SecretString>,
    matcher: OnceLock<Option<AhoCorasick>>,
}

fn build_secret_matcher(secrets: &HashMap<String, SecretString>) -> Option<AhoCorasick> {
    let patterns: Vec<&str> = secrets
        .values()
        .map(SecretString::expose)
        .filter(|v| v.len() >= 4)
        .collect();
    if patterns.is_empty() {
        return None;
    }
    AhoCorasick::new(patterns).ok()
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
        let mut secrets: HashMap<String, SecretString> = HashMap::new();

        if let Some(path) = secrets_file {
            let raw = Zeroizing::new(std::fs::read_to_string(path)?);
            let map: HashMap<String, String> = serde_json::from_str(&raw).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid secrets JSON in {}: {e}", path.display()),
                )
            })?;
            secrets.extend(map.into_iter().map(|(k, v)| (k, SecretString::new(v))));
        }

        for (k, v) in env_vars {
            if let Some(name) = k.strip_prefix("SUMEX_SECRET_")
                && !name.is_empty()
                && !v.is_empty()
            {
                secrets.insert(name.to_string(), SecretString::new(v));
            }
        }

        Ok(Self {
            secrets,
            matcher: OnceLock::new(),
        })
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.insert_secret(key, SecretString::new(value));
    }

    /// Inserts a typed `SecretString` entry into the vault.
    pub fn insert_secret(&mut self, key: impl Into<String>, value: SecretString) {
        self.secrets.insert(key.into(), value);
        self.matcher = OnceLock::new();
    }

    /// Scrubs all known secret values + common token formats from UTF-8 text without allocating
    /// when no registered secret or token pattern matches.
    pub fn redact_cow<'a>(&self, input: &'a str) -> Cow<'a, str> {
        static TOKEN_REGEX_SET: LazyLock<RegexSet> = LazyLock::new(|| {
            RegexSet::new([
                PEM_PATTERN,
                GH_PAT_PATTERN,
                GH_TOK_PATTERN,
                AWS_PATTERN,
                OTHER_TOK_PATTERN,
                SK_PATTERN,
            ])
            .unwrap_or_else(|e| panic!("invalid static secret RegexSet: {e}"))
        });
        static TOKEN_REGEXES: LazyLock<[Regex; 6]> = LazyLock::new(|| {
            [
                sumex_diff::compile_static_regex!(
                    r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----(?:[\s\S]*?-----END (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|(?:(?:\\[rn]|[ \t\r\n])*(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash):[^\r\n\\]*|[A-Za-z0-9+/=,:.-]+))*)"
                ),
                sumex_diff::compile_static_regex!(r"github_pat_[A-Za-z0-9_]{20,}"),
                sumex_diff::compile_static_regex!(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
                sumex_diff::compile_static_regex!(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
                sumex_diff::compile_static_regex!(
                    r"(?:xox[baprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36})"
                ),
                sumex_diff::compile_static_regex!(
                    r"(?:^|[^A-Za-z0-9])(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})"
                ),
            ]
        });

        let mut ranges: Vec<(usize, usize)> = Vec::new();

        if let Some(matcher) = self
            .matcher
            .get_or_init(|| build_secret_matcher(&self.secrets))
        {
            let mut marker_spans: Option<Vec<(usize, usize)>> = None;
            for m in matcher.find_overlapping_iter(input) {
                let spans = marker_spans.get_or_insert_with(|| {
                    input
                        .match_indices(REDACTED_MARKER)
                        .map(|(idx, _)| (idx, idx + REDACTED_MARKER.len()))
                        .collect()
                });
                let inside = spans
                    .iter()
                    .any(|&(ms, me)| m.start() >= ms && m.end() <= me);
                if !inside {
                    ranges.push((m.start(), m.end()));
                }
            }
        }

        let set_matches = TOKEN_REGEX_SET.matches(input);
        if set_matches.matched_any() {
            let regexes = &*TOKEN_REGEXES;
            for idx in set_matches.iter() {
                let Some(re) = regexes.get(idx) else {
                    continue;
                };
                if idx == 5 {
                    for caps in re.captures_iter(input) {
                        if let Some(m) = caps.get(1) {
                            ranges.push((m.start(), m.end()));
                        }
                    }
                } else {
                    for m in re.find_iter(input) {
                        ranges.push((m.start(), m.end()));
                    }
                }
            }
        }

        if ranges.is_empty() {
            return Cow::Borrowed(input);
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
            out.push_str(input.get(cursor..start).unwrap_or_default());
            out.push_str(REDACTED_MARKER);
            cursor = end;
        }
        out.push_str(input.get(cursor..).unwrap_or_default());
        Cow::Owned(out)
    }

    /// Scrubs all known secret values + common token formats from UTF-8 text.
    pub fn redact_str(&self, input: &str) -> String {
        self.redact_cow(input).into_owned()
    }

    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        if input.is_empty() {
            return Vec::new();
        }
        if let Ok(s) = std::str::from_utf8(input) {
            return match self.redact_cow(s) {
                Cow::Borrowed(_) => input.to_vec(),
                Cow::Owned(r) => r.into_bytes(),
            };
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

    #[test]
    fn secret_string_redacts_debug_display_and_redacts_in_vault() {
        let raw_tok = format!("dyn_tok_{}", "z".repeat(16));
        let secret: SecretString = raw_tok.as_str().into();
        let owned: SecretString = raw_tok.clone().into();
        assert_eq!(secret, owned);
        assert_eq!(secret.expose(), raw_tok);
        assert_eq!(secret.len(), raw_tok.len());
        assert!(!secret.is_empty());
        assert!(SecretString::new("").is_empty());
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains(&raw_tok));
        assert!(!format!("{secret}").contains(&raw_tok));

        let mut vault = SecretVault::new();
        vault.insert_secret("DYN_TOK", secret);
        assert_eq!(
            vault.redact_str(&format!("bearer={raw_tok}")),
            "bearer=[REDACTED_BY_SUMEX]"
        );
    }

    #[test]
    fn issue_164_redacts_overlapping_truncated_pem_and_many_secrets() {
        let mut vault = SecretVault::new();
        vault.insert("A", "abcd1234");
        vault.insert("B", "1234wxyz");
        vault.insert("SELF", "ababa");
        vault.insert("UTF8", "éaéa");
        vault.insert("MIN4", "sec4");

        assert_eq!(
            vault.redact_str("tok=abcd1234wxyz min=sec4"),
            "tok=[REDACTED_BY_SUMEX] min=[REDACTED_BY_SUMEX]"
        );
        assert_eq!(
            vault.redact_str("self=abababa mid=xababax"),
            "self=[REDACTED_BY_SUMEX] mid=x[REDACTED_BY_SUMEX]x"
        );
        assert_eq!(vault.redact_str("u=éaéaéa"), "u=[REDACTED_BY_SUMEX]");

        // Large secret count that exceeds regex NFA size limits must still redact every entry.
        let mut large_vault = SecretVault::new();
        let pad = "q".repeat(80);
        for i in 0..15_000 {
            large_vault.insert(format!("K{i}"), format!("huge_secret_{i:05}_{pad}"));
        }
        let first = format!("huge_secret_{:05}_{pad}", 0);
        let last = format!("huge_secret_{:05}_{pad}", 14_999);
        assert_eq!(
            large_vault.redact_str(&format!("a={first} b={last}")),
            "a=[REDACTED_BY_SUMEX] b=[REDACTED_BY_SUMEX]"
        );

        // Truncated PEM private key blocks (EOF after base64, before log text, header-only).
        let trunc_eof = format!(
            "key=-----BEGIN {}PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234/abc+def=",
            "RSA "
        );
        assert_eq!(vault.redact_str(&trunc_eof), "key=[REDACTED_BY_SUMEX]");

        let trunc_before_log = format!(
            "pem=-----BEGIN {}PRIVATE KEY-----\nMIIEvQIBADAN\nBgkqhki=\n[INFO] done",
            ""
        );
        assert_eq!(
            vault.redact_str(&trunc_before_log),
            "pem=[REDACTED_BY_SUMEX]\n[INFO] done"
        );

        let trunc_hdr_only = format!("hdr=-----BEGIN {}PRIVATE KEY-----", "EC ");
        assert_eq!(vault.redact_str(&trunc_hdr_only), "hdr=[REDACTED_BY_SUMEX]");

        // Issue #202: PGP block, truncated encrypted PEM with Proc-Type/DEK-Info, JSON-escaped \n,
        // and expanded API token formats (ASIA, _sk-, xoxb-, AIza, glpat-, npm_).
        let pgp_block = format!(
            "a=-----BEGIN {}-----\nABC123\n-----END {}----- z",
            "PGP PRIVATE KEY BLOCK", "PGP PRIVATE KEY BLOCK"
        );
        assert_eq!(vault.redact_str(&pgp_block), "a=[REDACTED_BY_SUMEX] z");

        let enc_pem = format!(
            "k=-----BEGIN {}PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123\nMIIEowIBAAKCAQEA",
            "RSA "
        );
        assert_eq!(vault.redact_str(&enc_pem), "k=[REDACTED_BY_SUMEX]");

        let json_pem = format!(
            r#"{{"k":"-----BEGIN {}PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nBgkqhki"}}"#,
            ""
        );
        assert_eq!(
            vault.redact_str(&json_pem),
            r#"{"k":"[REDACTED_BY_SUMEX]"}"#
        );

        let sts = format!("{}{}", "ASIA", "9".repeat(16));
        let usk = format!("prefix_{}{}", "sk-", "z".repeat(24));
        let slack = format!("{}{}", "xoxb-", "1".repeat(24));
        let google = format!("{}{}", "AIza", "B".repeat(35));
        let gitlab = format!("{}{}", "glpat-", "g".repeat(24));
        let npm = format!("{}{}", "npm_", "n".repeat(36));
        for (idx, tok) in [&sts, &usk, &slack, &google, &gitlab, &npm]
            .into_iter()
            .enumerate()
        {
            let line = format!("v={tok}!");
            let expected = if tok == &usk {
                "v=prefix_[REDACTED_BY_SUMEX]!"
            } else {
                "v=[REDACTED_BY_SUMEX]!"
            };
            assert_eq!(
                vault.redact_str(&line),
                expected,
                "failed redacting case #{idx}"
            );
        }

        // Inserting a new secret after redact_str populates OnceLock must invalidate the cached matcher.
        let mut dynamic_vault = SecretVault::new();
        dynamic_vault.insert("FIRST", "first_secret_1234");
        assert_eq!(
            dynamic_vault.redact_str("a=first_secret_1234"),
            "a=[REDACTED_BY_SUMEX]"
        );
        dynamic_vault.insert("SECOND", "second_secret_5678");
        assert_eq!(
            dynamic_vault.redact_str("a=first_secret_1234 b=second_secret_5678"),
            "a=[REDACTED_BY_SUMEX] b=[REDACTED_BY_SUMEX]"
        );
    }

    #[test]
    fn wave_c2_redact_cow_fast_path_and_all_regex_set_patterns() {
        let mut vault = SecretVault::new();
        vault.insert("MARKER_SUB", "REDACTED");
        assert!(matches!(
            vault.redact_cow("plain log line"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            vault.redact_cow("already [REDACTED_BY_SUMEX] here"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            vault.redact_cow("literal REDACTED outside marker"),
            Cow::Owned(ref s) if s == "literal [REDACTED_BY_SUMEX] outside marker"
        ));

        let pem = format!(
            "-----{} PRIVATE KEY-----\n{}\n-----{} PRIVATE KEY-----",
            "BEGIN RSA",
            "A".repeat(32),
            "END RSA"
        );
        let gh_pat = format!("github_pat_{}", "a".repeat(24));
        let gh_tok = format!("ghp_{}", "b".repeat(36));
        let aws = format!("AKIA{}", "1".repeat(16));
        let slack = format!("xoxb-{}", "c".repeat(24));
        let sk = format!("sk-proj-{}", "d".repeat(24));
        for sample in [pem, gh_pat, gh_tok, aws, slack, sk] {
            let line = format!("tok={sample} end");
            let cow = vault.redact_cow(&line);
            assert!(matches!(cow, Cow::Owned(_)), "expected Owned for {line}");
            assert_eq!(cow.as_ref(), "tok=[REDACTED_BY_SUMEX] end");
        }

        assert!(vault.redact_bytes(&[]).is_empty());
        assert_eq!(vault.redact_bytes(b"clean utf8"), b"clean utf8");
        let mut invalid = vec![0xffu8, b' '];
        invalid.extend_from_slice(format!("ghp_{}", "z".repeat(30)).as_bytes());
        let cleaned_invalid = vault.redact_bytes(&invalid);
        assert!(String::from_utf8_lossy(&cleaned_invalid).contains(REDACTED_MARKER));
    }
}
