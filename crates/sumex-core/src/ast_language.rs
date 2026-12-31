// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstLanguage {
    Rust,
    TypeScript,
    Tsx,
    Python,
    Go,
    Java,
}

impl AstLanguage {
    pub const ALL: [Self; 6] = [
        Self::Rust,
        Self::TypeScript,
        Self::Tsx,
        Self::Python,
        Self::Go,
        Self::Java,
    ];

    pub fn all() -> &'static [Self] {
        &Self::ALL
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::Python => "python",
            Self::Go => "go",
            Self::Java => "java",
        }
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        match path.extension().and_then(|e| e.to_str()) {
            Some("rs") => Some(Self::Rust),
            Some("ts") => Some(Self::TypeScript),
            Some("tsx") => Some(Self::Tsx),
            Some("py" | "pyi") => Some(Self::Python),
            Some("go") => Some(Self::Go),
            Some("java") => Some(Self::Java),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "typescript" | "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "python" | "py" => Some(Self::Python),
            "go" | "golang" => Some(Self::Go),
            "java" => Some(Self::Java),
            _ => None,
        }
    }

    /// Expands a language config name into all matching `AstLanguage` variants.
    /// `"typescript"` / `"ts"` enables both `.ts` (`TypeScript`) and `.tsx` (`Tsx`).
    pub fn enabled_for(name: &str) -> &'static [Self] {
        match name.to_lowercase().as_str() {
            "rust" | "rs" => &[Self::Rust],
            "typescript" | "ts" => &[Self::TypeScript, Self::Tsx],
            "tsx" => &[Self::Tsx],
            "python" | "py" => &[Self::Python],
            "go" | "golang" => &[Self::Go],
            "java" => &[Self::Java],
            _ => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ast_language_all_and_canonical_names() {
        assert_eq!(AstLanguage::all(), &AstLanguage::ALL);
        assert_eq!(
            AstLanguage::all(),
            &[
                AstLanguage::Rust,
                AstLanguage::TypeScript,
                AstLanguage::Tsx,
                AstLanguage::Python,
                AstLanguage::Go,
                AstLanguage::Java,
            ]
        );
        let expected = [
            (AstLanguage::Rust, "rust"),
            (AstLanguage::TypeScript, "typescript"),
            (AstLanguage::Tsx, "tsx"),
            (AstLanguage::Python, "python"),
            (AstLanguage::Go, "go"),
            (AstLanguage::Java, "java"),
        ];
        for (lang, name) in expected {
            assert_eq!(lang.canonical_name(), name);
        }
    }

    #[test]
    fn ast_language_from_path_covers_all_extensions_and_unknowns() {
        assert_eq!(
            AstLanguage::from_path(Path::new("foo.rs")),
            Some(AstLanguage::Rust)
        );
        assert_eq!(
            AstLanguage::from_path(Path::new("foo.ts")),
            Some(AstLanguage::TypeScript)
        );
        assert_eq!(
            AstLanguage::from_path(Path::new("foo.tsx")),
            Some(AstLanguage::Tsx)
        );
        assert_eq!(
            AstLanguage::from_path(Path::new("foo.py")),
            Some(AstLanguage::Python)
        );
        assert_eq!(
            AstLanguage::from_path(Path::new("foo.pyi")),
            Some(AstLanguage::Python)
        );
        assert_eq!(
            AstLanguage::from_path(Path::new("foo.go")),
            Some(AstLanguage::Go)
        );
        assert_eq!(
            AstLanguage::from_path(Path::new("Foo.java")),
            Some(AstLanguage::Java)
        );
        assert_eq!(AstLanguage::from_path(Path::new("Makefile")), None);
        assert_eq!(AstLanguage::from_path(Path::new("README.md")), None);
    }

    #[test]
    fn ast_language_from_name_and_enabled_for_cover_all_aliases() {
        for (name, expected) in [
            ("rust", Some(AstLanguage::Rust)),
            ("RS", Some(AstLanguage::Rust)),
            ("typescript", Some(AstLanguage::TypeScript)),
            ("TS", Some(AstLanguage::TypeScript)),
            ("tsx", Some(AstLanguage::Tsx)),
            ("python", Some(AstLanguage::Python)),
            ("PY", Some(AstLanguage::Python)),
            ("go", Some(AstLanguage::Go)),
            ("GoLang", Some(AstLanguage::Go)),
            ("java", Some(AstLanguage::Java)),
            ("cobol", None),
        ] {
            assert_eq!(AstLanguage::from_name(name), expected, "name={name}");
        }

        for (name, expected) in [
            ("rust", &[AstLanguage::Rust][..]),
            ("rs", &[AstLanguage::Rust][..]),
            (
                "typescript",
                &[AstLanguage::TypeScript, AstLanguage::Tsx][..],
            ),
            ("ts", &[AstLanguage::TypeScript, AstLanguage::Tsx][..]),
            ("tsx", &[AstLanguage::Tsx][..]),
            ("python", &[AstLanguage::Python][..]),
            ("py", &[AstLanguage::Python][..]),
            ("go", &[AstLanguage::Go][..]),
            ("golang", &[AstLanguage::Go][..]),
            ("java", &[AstLanguage::Java][..]),
            ("unknown", &[][..]),
        ] {
            assert_eq!(AstLanguage::enabled_for(name), expected, "name={name}");
        }
    }
}
