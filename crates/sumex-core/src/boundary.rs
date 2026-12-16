use globset::GlobMatcher;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

/// Typed validation error returned when crossing untrusted input boundaries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BoundaryError {
    #[error("invalid sha256 digest '{0}'")]
    InvalidSha256(String),
    #[error("unsafe workspace relative path '{0}'")]
    UnsafeRelPath(String),
    #[error("unsafe git revision '{0}'")]
    UnsafeGitRev(String),
    #[error("invalid glob pattern '{pattern}': {reason}")]
    InvalidGlob { pattern: String, reason: String },
}

pub(crate) fn has_windows_drive_prefix(raw: &str) -> bool {
    matches!(raw.as_bytes(), [first, b':', ..] if first.is_ascii_alphabetic())
}

pub(crate) fn is_safe_relative_path_str(raw: &str, allow_empty: bool) -> bool {
    if (!allow_empty && raw.is_empty())
        || raw.contains('\0')
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || has_windows_drive_prefix(raw)
    {
        return false;
    }
    !raw.split(['/', '\\']).any(|seg| seg == "..")
}

/// Validated lowercase 64-character SHA-256 hex digest (accepting optional `sha256:` prefix).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Parses a SHA-256 hex digest with optional `sha256:` prefix into canonical lowercase hex.
    pub fn parse(raw: &str) -> Result<Self, BoundaryError> {
        let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BoundaryError::InvalidSha256(raw.to_string()));
        }
        Ok(Self(hex.to_ascii_lowercase()))
    }

    /// Returns the 64-character lowercase hex string.
    pub fn hex(&self) -> &str {
        &self.0
    }

    /// Returns the canonical `sha256:<hex>` formatted digest.
    pub fn prefixed(&self) -> String {
        format!("sha256:{}", self.0)
    }

    /// Returns the two-character CAS directory shard prefix.
    pub fn shard_prefix(&self) -> &str {
        self.0.get(..2).unwrap_or("")
    }

    /// Returns the relative object path `<shard>/<hex>` inside a CAS `objects/` root.
    pub fn relative_object_path(&self) -> PathBuf {
        PathBuf::from(self.shard_prefix()).join(&self.0)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Sha256Digest {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for Sha256Digest {
    type Err = BoundaryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Validated non-empty workspace-relative path free of traversal, root, or device prefixes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkspaceRelPath(PathBuf);

impl WorkspaceRelPath {
    /// Parses and normalizes a non-empty workspace-relative file path.
    pub fn parse(raw: &str) -> Result<Self, BoundaryError> {
        if !is_safe_relative_path_str(raw, false) {
            return Err(BoundaryError::UnsafeRelPath(raw.to_string()));
        }
        let clean: PathBuf = Path::new(raw)
            .components()
            .filter_map(|comp| match comp {
                Component::Normal(seg) => Some(seg),
                _ => None,
            })
            .collect();
        if clean.as_os_str().is_empty() {
            return Err(BoundaryError::UnsafeRelPath(raw.to_string()));
        }
        Ok(Self(clean))
    }

    /// Returns the normalized relative path slice.
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Consumes the newtype and returns the owned relative `PathBuf`.
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl fmt::Display for WorkspaceRelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

impl AsRef<Path> for WorkspaceRelPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl FromStr for WorkspaceRelPath {
    type Err = BoundaryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Validated Git revision / ref name safe to pass to `git rev-parse --end-of-options` and mirrors.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SafeGitRev(String);

impl SafeGitRev {
    /// Parses an untrusted Git branch, tag, or commit SHA string.
    pub fn parse(raw: &str) -> Result<Self, BoundaryError> {
        if raw.is_empty()
            || raw.starts_with('-')
            || raw.contains("..")
            || raw.contains("@{")
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
        {
            return Err(BoundaryError::UnsafeGitRev(raw.to_string()));
        }
        Ok(Self(raw.to_string()))
    }

    /// Returns the validated revision string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SafeGitRev {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SafeGitRev {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for SafeGitRev {
    type Err = BoundaryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Validated workspace-confined glob pattern with precompiled matcher.
#[derive(Debug, Clone)]
pub struct ValidatedGlob {
    pattern: String,
    matcher: GlobMatcher,
}

impl ValidatedGlob {
    /// Parses a relative workspace glob pattern and compiles its `globset` matcher.
    pub fn parse(raw: &str) -> Result<Self, BoundaryError> {
        if !is_safe_relative_path_str(raw, false) {
            return Err(BoundaryError::UnsafeRelPath(raw.to_string()));
        }
        let matcher = globset::Glob::new(raw)
            .map_err(|err| BoundaryError::InvalidGlob {
                pattern: raw.to_string(),
                reason: err.to_string(),
            })?
            .compile_matcher();
        Ok(Self {
            pattern: raw.to_string(),
            matcher,
        })
    }

    /// Returns the original validated glob pattern string.
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// Returns `true` when `path` matches the compiled glob.
    pub fn is_match(&self, path: &Path) -> bool {
        self.matcher.is_match(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_digest_parses_normalizes_and_rejects_malformed() {
        let upper = format!("AB{}", "cd".repeat(31));
        let raw_prefixed = format!("sha256:{upper}");
        let parsed: Sha256Digest = raw_prefixed.parse().unwrap();
        let expected_hex = upper.to_ascii_lowercase();
        assert_eq!(parsed.hex(), expected_hex);
        assert_eq!(parsed.as_ref(), expected_hex);
        assert_eq!(parsed.prefixed(), format!("sha256:{expected_hex}"));
        assert_eq!(parsed.to_string(), format!("sha256:{expected_hex}"));
        assert_eq!(parsed.shard_prefix(), "ab");
        assert_eq!(
            parsed.relative_object_path(),
            PathBuf::from("ab").join(&expected_hex)
        );
        assert_eq!(Sha256Digest::parse(&expected_hex).unwrap(), parsed);

        assert!(matches!(
            Sha256Digest::parse("sha256:abcd"),
            Err(BoundaryError::InvalidSha256(_))
        ));
        assert!(matches!(
            Sha256Digest::parse(&"z".repeat(64)),
            Err(BoundaryError::InvalidSha256(_))
        ));
    }

    #[test]
    fn workspace_rel_path_normalizes_and_rejects_unsafe_inputs() {
        let rel: WorkspaceRelPath = "./src//lib.rs".parse().unwrap();
        assert_eq!(rel.as_path(), Path::new("src/lib.rs"));
        assert_eq!(rel.as_ref(), Path::new("src/lib.rs"));
        assert_eq!(rel.to_string(), "src/lib.rs");
        assert_eq!(rel.clone().into_path_buf(), PathBuf::from("src/lib.rs"));

        assert!(WorkspaceRelPath::parse("C\\literal").is_ok());

        for bad in [
            "",
            ".",
            "./",
            "src\0lib.rs",
            "/etc/passwd",
            "\\Windows\\System32",
            "C:",
            "C:foo",
            "1:",
            "../secret",
            "a/../../b",
            "a\\..\\b",
        ] {
            if bad == "1:" {
                assert!(WorkspaceRelPath::parse(bad).is_ok());
                continue;
            }
            assert!(
                matches!(
                    WorkspaceRelPath::parse(bad),
                    Err(BoundaryError::UnsafeRelPath(_))
                ),
                "expected UnsafeRelPath for {bad:?}"
            );
        }

        assert!(is_safe_relative_path_str("", true));
        assert!(!is_safe_relative_path_str("", false));
    }

    #[test]
    fn safe_git_rev_accepts_valid_refs_and_rejects_injection() {
        for good in ["HEAD", "main", "feature/issue-121_v0.2.0", &"a".repeat(40)] {
            let parsed: SafeGitRev = good.parse().unwrap();
            assert_eq!(parsed.as_str(), good);
            assert_eq!(parsed.as_ref(), good);
            assert_eq!(parsed.to_string(), good);
        }
        for bad in [
            "",
            "--output=/tmp/pwn",
            "-v",
            "a..b",
            "HEAD@{1}",
            "HEAD bad",
            "main;id",
            "HEAD\n",
        ] {
            assert!(
                matches!(SafeGitRev::parse(bad), Err(BoundaryError::UnsafeGitRev(_))),
                "expected UnsafeGitRev for {bad:?}"
            );
        }
    }

    #[test]
    fn validated_glob_rejects_escapes_and_bad_syntax_and_matches_rel_paths() {
        let glob = ValidatedGlob::parse("crates/**/*.rs").unwrap();
        assert_eq!(glob.as_str(), "crates/**/*.rs");
        assert!(glob.is_match(Path::new("crates/sumex-core/src/lib.rs")));
        assert!(!glob.is_match(Path::new("docs/README.md")));

        assert!(matches!(
            ValidatedGlob::parse("../**/*.rs"),
            Err(BoundaryError::UnsafeRelPath(_))
        ));
        assert!(matches!(
            ValidatedGlob::parse("crates/[unclosed"),
            Err(BoundaryError::InvalidGlob { .. })
        ));
    }
}
