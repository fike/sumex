// SPDX-License-Identifier: Apache-2.0

mod normalize;
pub mod queries;
pub mod registry;
mod rust;
pub mod semantic_diff;
mod typescript;
pub mod wasm_cache;

pub use semantic_diff::{
    FileSemanticDiff, ModifiedSignature, SemanticDiffSummary, diff_file_public_api,
    summarize_semantic_diffs,
};

use crate::cas::sha256_hex;
use rust::{ExtractMode, RustCollector, collect_rust_local_names};
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::path::Path;
use std::time::{Duration, Instant};
use tree_sitter::{Node, ParseOptions, Parser, Tree};
use typescript::{TsCollector, TsScope};

/// Maximum source file size in bytes parsed via `tree-sitter` before falling back to `exact:` hash.
pub const MAX_AST_SOURCE_BYTES: usize = 2 * 1024 * 1024;
pub(super) const MAX_AST_PARSE_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const MAX_AST_WALK_DEPTH: usize = 128;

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

    pub fn tree_sitter_language(self) -> tree_sitter::Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Java => tree_sitter_java::LANGUAGE.into(),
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

fn exact_hash(source: &str) -> String {
    format!("exact:{}", sha256_hex(source.as_bytes()))
}

fn is_ast_parse_timed_out(elapsed: Duration, timeout: Duration) -> bool {
    elapsed >= timeout
}

fn parse_ast_with_limits(
    lang: AstLanguage,
    source: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Option<Tree> {
    if source.len() > max_bytes {
        return None;
    }
    let mut parser = Parser::new();
    let ts_lang = lang.tree_sitter_language();
    parser.set_language(&ts_lang).ok()?;
    let bytes = source.as_bytes();
    let start = Instant::now();
    let mut progress = |_state: &tree_sitter::ParseState| {
        if is_ast_parse_timed_out(start.elapsed(), timeout) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let options = ParseOptions::new().progress_callback(&mut progress);
    parser.parse_with_options(
        &mut |offset, _| bytes.get(offset..).unwrap_or_default(),
        None,
        Some(options),
    )
}

fn parse_ast(lang: AstLanguage, source: &str) -> Option<Tree> {
    parse_ast_with_limits(lang, source, MAX_AST_SOURCE_BYTES, MAX_AST_PARSE_TIMEOUT)
}

struct ExtractedApi {
    signatures: Vec<String>,
    needs_exact: bool,
}

fn extract_from_tree(lang: AstLanguage, root: Node<'_>, bytes: &[u8]) -> ExtractedApi {
    extract_from_tree_with_mode(lang, root, bytes, ExtractMode::HashSound)
}

fn extract_from_tree_with_mode(
    lang: AstLanguage,
    root: Node<'_>,
    bytes: &[u8],
    mode: ExtractMode,
) -> ExtractedApi {
    let mut signatures = Vec::new();
    let mut needs_exact = false;
    match lang {
        AstLanguage::Rust => {
            let mut local_names = HashSet::new();
            collect_rust_local_names(root, bytes, &mut local_names);
            let mut mod_path = Vec::new();
            let mut collector = RustCollector::new(bytes, &local_names, mode);
            collector.collect_module(root, true, &mut mod_path, 0);
            if mode == ExtractMode::HashSound {
                collector.resolve_referenced_private_items();
            }
            signatures = collector.out;
            needs_exact = collector.needs_exact;
        }
        AstLanguage::TypeScript | AstLanguage::Tsx => {
            let scope = TsScope::default();
            let mut collector = TsCollector {
                src: bytes,
                out: &mut signatures,
                needs_exact: &mut needs_exact,
                mode,
                referenced_imports: HashSet::new(),
            };
            collector.collect_public(root, "", &scope, 0);
            collector.flush_referenced_imports();
        }
        AstLanguage::Python | AstLanguage::Go | AstLanguage::Java => {
            if let Some(pack) =
                registry::LanguagePackRegistry::builtin().get_by_name(lang.canonical_name())
            {
                return registry::extract_public_api_with_pack(pack, root, bytes);
            }
            needs_exact = true;
        }
    }
    ExtractedApi {
        signatures,
        needs_exact,
    }
}

/// Computes a structural SHA-256 hash over only the public API signatures of a source file,
/// ignoring private items, function bodies, comments, and whitespace formatting.
pub fn public_api_hash(lang: AstLanguage, source: &str) -> String {
    let Some(tree) = parse_ast(lang, source) else {
        return exact_hash(source);
    };
    let root = tree.root_node();
    if root.has_error() {
        return exact_hash(source);
    }
    let extracted = extract_from_tree(lang, root, source.as_bytes());
    if extracted.needs_exact {
        return exact_hash(source);
    }
    let mut sigs = extracted.signatures;
    sigs.sort();
    let joined = sigs.join("\n");
    sha256_hex(joined.as_bytes())
}

/// Extracts normalized public API signatures using `tree-sitter`.
pub fn extract_public_signatures(lang: AstLanguage, source: &str) -> Vec<String> {
    let Some(tree) = parse_ast(lang, source) else {
        return vec![];
    };
    extract_from_tree(lang, tree.root_node(), source.as_bytes()).signatures
}

/// Extracts normalized public API signatures, returning `None` if parsing fails or has syntax errors.
pub fn extract_public_signatures_checked(lang: AstLanguage, source: &str) -> Option<Vec<String>> {
    let tree = parse_ast(lang, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    Some(extract_from_tree(lang, root, source.as_bytes()).signatures)
}

/// Extracts header-only public API signatures for semantic PR diffs, returning `None` if parsing fails or has syntax errors.
pub(super) fn extract_public_signatures_for_diff(
    lang: AstLanguage,
    source: &str,
) -> Option<Vec<String>> {
    let tree = parse_ast(lang, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    Some(
        extract_from_tree_with_mode(
            lang,
            root,
            source.as_bytes(),
            ExtractMode::DisplayHeaderOnly,
        )
        .signatures,
    )
}

#[cfg(test)]
mod tests {
    use super::normalize::*;
    use super::*;

    #[test]
    fn rust_internal_body_change_preserves_public_api_hash() {
        let v1 = r#"
            // Comment 1
            pub fn compute(x: u32, y: u32) -> u32 {
                x + y
            }
            fn private_helper() -> u32 { 42 }
        "#;
        let v2 = r#"
            /// Different doc comment
            pub fn compute(x: u32, y: u32) -> u32 {
                let tmp = x.saturating_add(y);
                tmp
            }
            fn private_helper() -> u32 { 999 }
        "#;
        let v3_changed_sig = r#"
            pub fn compute(x: u64, y: u64) -> u64 {
                x + y
            }
        "#;

        assert_eq!(
            public_api_hash(AstLanguage::Rust, v1),
            public_api_hash(AstLanguage::Rust, v2)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Rust, v1),
            public_api_hash(AstLanguage::Rust, v3_changed_sig)
        );
    }

    #[test]
    fn wave_c3_checked_signatures_and_cfg_test_exclusion_in_semantic_diff() {
        let valid_src = r#"
            pub fn api(x: u32) -> u32 {
                x + 1
            }

            #[cfg(not(test))]
            pub fn prod_only() -> bool {
                true
            }

            #[cfg(feature = "test")]
            pub fn feat_test() -> bool {
                true
            }

            #[cfg(test)]
            mod tests {
                pub struct Dummy;
                pub trait Driver {
                    fn run(&self);
                }
                impl Driver for Dummy {
                    fn run(&self) {}
                }
            }

            #[cfg(/* comment */ test )]
            pub fn spaced_test_helper() {}
        "#;

        let checked = extract_public_signatures_checked(AstLanguage::Rust, valid_src)
            .expect("valid Rust must return Some");
        assert!(checked.iter().any(|s| s == "pub fn api(x: u32) -> u32"));
        assert!(checked.iter().any(|s| s.contains("impl Driver for Dummy")));
        assert!(checked.iter().any(|s| s.contains("spaced_test_helper")));

        let invalid_src = "pub fn broken( {";
        assert_eq!(
            extract_public_signatures_checked(AstLanguage::Rust, invalid_src),
            None
        );

        let diff_sigs = extract_public_signatures_for_diff(AstLanguage::Rust, valid_src)
            .expect("valid Rust diff must return Some");
        assert!(diff_sigs.iter().any(|s| s == "pub fn api(x: u32) -> u32"));
        assert!(diff_sigs.iter().any(|s| s.contains("pub fn prod_only()")));
        assert!(diff_sigs.iter().any(|s| s.contains("pub fn feat_test()")));
        assert!(
            !diff_sigs
                .iter()
                .any(|s| s.contains("impl Driver for Dummy") || s.contains("mod tests")),
            "unexpected #[cfg(test)] leak in diff sigs: {diff_sigs:?}"
        );
        assert!(
            !diff_sigs.iter().any(|s| s.contains("spaced_test_helper")),
            "unexpected #[cfg(/* comment */ test )] leak in diff sigs: {diff_sigs:?}"
        );
    }

    #[test]
    fn typescript_internal_body_change_preserves_public_api_hash() {
        let v1 = r#"
            export function greet(name: string): string {
                return "Hello " + name;
            }
        "#;
        let v2 = r#"
            export function greet(name: string): string {
                const prefix = "Hi ";
                return prefix + name;
            }
        "#;
        let v3 = r#"
            export function greet(name: string, excited: boolean): string {
                return name;
            }
        "#;

        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, v1),
            public_api_hash(AstLanguage::TypeScript, v2)
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, v1),
            public_api_hash(AstLanguage::TypeScript, v3)
        );
    }

    #[test]
    fn extracts_all_rust_and_ts_public_items_and_detects_languages() {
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
        assert_eq!(AstLanguage::from_path(Path::new("README.md")), None);

        assert_eq!(AstLanguage::from_name("rust"), Some(AstLanguage::Rust));
        assert_eq!(AstLanguage::from_name("RS"), Some(AstLanguage::Rust));
        assert_eq!(
            AstLanguage::from_name("typescript"),
            Some(AstLanguage::TypeScript)
        );
        assert_eq!(AstLanguage::from_name("ts"), Some(AstLanguage::TypeScript));
        assert_eq!(AstLanguage::from_name("tsx"), Some(AstLanguage::Tsx));
        assert_eq!(AstLanguage::from_name("python"), Some(AstLanguage::Python));
        assert_eq!(AstLanguage::from_name("py"), Some(AstLanguage::Python));
        assert_eq!(AstLanguage::from_name("go"), Some(AstLanguage::Go));
        assert_eq!(AstLanguage::from_name("golang"), Some(AstLanguage::Go));
        assert_eq!(AstLanguage::from_name("java"), Some(AstLanguage::Java));
        assert_eq!(AstLanguage::from_name("cobol"), None);
        assert_eq!(
            AstLanguage::enabled_for("typescript"),
            &[AstLanguage::TypeScript, AstLanguage::Tsx]
        );
        assert_eq!(AstLanguage::enabled_for("tsx"), &[AstLanguage::Tsx]);
        assert_eq!(AstLanguage::enabled_for("rust"), &[AstLanguage::Rust]);
        assert_eq!(AstLanguage::enabled_for("python"), &[AstLanguage::Python]);
        assert_eq!(AstLanguage::enabled_for("go"), &[AstLanguage::Go]);
        assert_eq!(AstLanguage::enabled_for("java"), &[AstLanguage::Java]);
        assert!(AstLanguage::enabled_for("cobol").is_empty());

        let rust_src = r#"
            pub struct PublicCfg { pub port: u16 }
            struct PrivateCfg { port: u16 }
            pub mod sub {
                pub fn inner_pub(x: i32) -> i32 { x }
                fn inner_priv() {}
            }
            pub mod external_mod;
            impl PublicCfg {
                pub fn port(&self) -> u16 { self.port }
                fn secret_port(&self) -> u16 { 0 }
            }
        "#;
        let rust_sigs = extract_public_signatures(AstLanguage::Rust, rust_src).join("\n");
        assert!(rust_sigs.contains("pub struct PublicCfg"));
        assert!(!rust_sigs.contains("PrivateCfg"));
        assert!(rust_sigs.contains("pub fn inner_pub"));
        assert!(!rust_sigs.contains("inner_priv"));
        assert!(rust_sigs.contains("pub mod external_mod;"));
        assert!(rust_sigs.contains("impl PublicCfg :: pub fn port"));
        assert!(!rust_sigs.contains("secret_port"));

        let ts_src = r#"
            export interface User { id: string; }
            export class Service { run(): void {} }
            export const VERSION = "1.0";
            const internalVar = 42;
        "#;
        let ts_sigs = extract_public_signatures(AstLanguage::TypeScript, ts_src).join("\n");
        assert!(ts_sigs.contains("export interface User"));
        assert!(ts_sigs.contains("export class Service"));
        assert!(ts_sigs.contains("export const VERSION"));
        assert!(!ts_sigs.contains("internalVar"));
    }

    #[test]
    fn rust_extracts_trait_impls_reexports_statics_unions_and_exported_macros() {
        let v1 = r#"
            pub use crate::inner::{Alpha, Beta as PublicBeta};
            pub static MAX_CONNS: usize = 64;
            pub union RawPayload {
                pub i: i64,
                pub f: f64,
            }
            pub struct Widget {
                pub id: u32,
            }
            impl std::fmt::Display for Widget {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, "{}", self.id)
                }
            }
            #[macro_export]
            macro_rules! sumex_tag {
                ($x:expr) => { concat!("tag:", $x) };
            }
            macro_rules! private_macro {
                () => { 1 };
            }
            static PRIVATE_STAT: u8 = 1;
            union PrivateUnion { a: u8, b: i8 }
            use std::collections::HashMap;
        "#;
        let v2_body_only = r#"
            // Changed comment and trait impl body + private macro only
            pub use crate::inner::{Alpha, Beta as PublicBeta};
            pub static MAX_CONNS: usize = 64;
            pub union RawPayload {
                pub i: i64,
                pub f: f64,
            }
            pub struct Widget {
                pub id: u32,
            }
            impl std::fmt::Display for Widget {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    let formatted = format!("widget-{}", self.id);
                    f.write_str(&formatted)
                }
            }
            #[macro_export]
            macro_rules! sumex_tag {
                ($x:expr) => { concat!("tag:", $x) };
            }
            macro_rules! private_macro {
                () => { 999 };
            }
            static PRIVATE_STAT: u8 = 2;
            union PrivateUnion { a: u16, b: i16 }
            use std::collections::BTreeMap;
        "#;

        let sigs = extract_public_signatures(AstLanguage::Rust, v1).join("\n");
        assert!(sigs.contains("pub use crate::inner::{Alpha, Beta as PublicBeta};"));
        assert!(sigs.contains("pub static MAX_CONNS: usize = 64;"));
        assert!(sigs.contains("pub union RawPayload"));
        assert!(sigs.contains("impl std::fmt::Display for Widget :: fn fmt"));
        assert!(sigs.contains("#[macro_export] macro_rules! sumex_tag"));
        assert!(!sigs.contains("private_macro"));
        assert!(!sigs.contains("PRIVATE_STAT"));
        assert!(!sigs.contains("PrivateUnion"));
        assert!(!sigs.contains("HashMap"));

        assert_eq!(
            public_api_hash(AstLanguage::Rust, v1),
            public_api_hash(AstLanguage::Rust, v2_body_only)
        );

        // Changing any of the newly extracted public items MUST change public_api_hash
        let changed_variants = [
            v1.replace("PublicBeta", "OtherBeta"),
            v1.replace("MAX_CONNS: usize", "MAX_CONNS: u64"),
            v1.replace("pub f: f64", "pub f: f32"),
            v1.replace("fn fmt(&self", "fn fmt(&mut self"),
            v1.replace("concat!(\"tag:\", $x)", "concat!(\"v2:\", $x)"),
        ];
        let base_hash = public_api_hash(AstLanguage::Rust, v1);
        for variant in changed_variants {
            assert_ne!(base_hash, public_api_hash(AstLanguage::Rust, &variant));
        }
    }

    #[test]
    fn typescript_extracts_classes_arrow_functions_default_and_reexports() {
        let v1 = r#"
            export class Client {
                public readonly baseUrl: string = "https://a.invalid";
                private token: string = "secret-v1";
                #internalCounter = 0;

                public fetchUser(id: string): Promise<string> {
                    return Promise.resolve(this.token + id);
                }

                private helper(n: number): number {
                    return n + 1;
                }
            }

            export const compute = (a: number, b: number): number => {
                return a + b;
            };

            export const concise = (x: string): number => x.length;

            export default function renderWidget(title: string): string {
                return "[" + title + "]";
            }

            export { Foo, Bar as Baz } from "./mod";
            export * from "./shared";
            export * as utils from "./utils";
        "#;
        let v2_body_only = r#"
            export class Client {
                public readonly baseUrl: string = "https://b.invalid";
                private token: string = "secret-v2";
                #internalCounter = 99;

                public fetchUser(id: string): Promise<string> {
                    const url = this.baseUrl + "/" + id;
                    return Promise.resolve(url);
                }

                private helper(n: number, extra: boolean): string {
                    return String(n) + String(extra);
                }
            }

            export const compute = (a: number, b: number): number => {
                const sum = a + b;
                return sum * 1;
            };

            export const concise = (x: string): number => (x.trim().length);

            export default function renderWidget(title: string): string {
                const wrapped = `<${title}>`;
                return wrapped;
            }

            export { Foo, Bar as Baz } from "./mod";
            export * from "./shared";
            export * as utils from "./utils";
        "#;

        let sigs = extract_public_signatures(AstLanguage::TypeScript, v1).join("\n");
        assert!(sigs.contains("fetchUser(id: string): Promise<string>"));
        assert!(sigs.contains("public readonly baseUrl: string"));
        assert!(!sigs.contains("helper"));
        assert!(!sigs.contains("token"));
        assert!(!sigs.contains("#internalCounter"));
        assert!(sigs.contains("export const compute = (a: number, b: number): number =>"));
        assert!(!sigs.contains("return a + b"));
        assert!(sigs.contains("export const concise = (x: string): number =>"));
        assert!(sigs.contains("export default function renderWidget(title: string): string"));
        assert!(sigs.contains("export { Foo, Bar as Baz } from \"./mod\""));
        assert!(sigs.contains("export * from \"./shared\""));
        assert!(sigs.contains("export * as utils from \"./utils\""));

        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, v1),
            public_api_hash(AstLanguage::TypeScript, v2_body_only)
        );

        let base_hash = public_api_hash(AstLanguage::TypeScript, v1);
        for variant in [
            v1.replace("fetchUser(id: string)", "fetchUser(id: number)"),
            v1.replace("baseUrl: string", "baseUrl: URL"),
            v1.replace("compute = (a: number, b: number)", "compute = (a: number)"),
            v1.replace(
                "renderWidget(title: string)",
                "renderWidget(title: string, icon: string)",
            ),
            v1.replace("Bar as Baz", "Bar as RenamedBaz"),
            v1.replace("./shared", "./shared-v2"),
            v1.replace("as utils", "as helpers"),
        ] {
            assert_ne!(
                base_hash,
                public_api_hash(AstLanguage::TypeScript, &variant)
            );
        }
    }

    #[test]
    fn tsx_uses_jsx_grammar_and_preserves_hash_across_jsx_body_edits() {
        let tsx_v1 = r#"
            export interface BadgeProps { label: string; }
            export const Badge = ({ label }: BadgeProps): JSX.Element => {
                return <span className="badge">{label}</span>;
            };
            export default function Card({ title }: { title: string }): JSX.Element {
                return <section><h1>{title}</h1></section>;
            }
        "#;
        let tsx_v2 = r#"
            export interface BadgeProps { label: string; }
            export const Badge = ({ label }: BadgeProps): JSX.Element => {
                return <div data-testid="badge"><strong className="inner">{label}</strong></div>;
            };
            export default function Card({ title }: { title: string }): JSX.Element {
                return <article><header>{title}</header></article>;
            }
        "#;
        let tsx_v3_sig_change = r#"
            export interface BadgeProps { label: string; }
            export const Badge = ({ label, tone }: BadgeProps & { tone: string }): JSX.Element => {
                return <span className="badge">{label}</span>;
            };
            export default function Card({ title }: { title: string }): JSX.Element {
                return <section><h1>{title}</h1></section>;
            }
        "#;

        let tsx_lang = AstLanguage::from_path(Path::new("Component.tsx")).unwrap();
        let sigs = extract_public_signatures(tsx_lang, tsx_v1).join("\n");
        assert!(sigs.contains("export const Badge = ({ label }: BadgeProps): JSX.Element =>"));
        assert!(
            sigs.contains(
                "export default function Card({ title }: { title: string }): JSX.Element"
            )
        );
        assert!(!sigs.contains("className"));
        assert_eq!(
            public_api_hash(tsx_lang, tsx_v1),
            public_api_hash(tsx_lang, tsx_v2)
        );
        assert_ne!(
            public_api_hash(tsx_lang, tsx_v1),
            public_api_hash(tsx_lang, tsx_v3_sig_change)
        );
    }

    #[test]
    fn rust_and_ts_cover_nested_mods_comments_namespaces_abstract_and_edge_cases() {
        let rust_v1 = r#"
            mod private_inner {
                pub fn trapped_in_private_mod() {}
                impl Send for super::Token {}
                impl super::Token {
                    pub const KIND: u8 = 1;
                    pub type Inner = u16;
                }
                #[macro_export]
                #[allow(unused)]
                // doc comment between attr and macro
                macro_rules! exported_from_private_mod {
                    () => { 1 };
                }
            }
            #[doc = "macro_export"]
            macro_rules! doc_only_macro {
                () => { 1 };
            }
            #[macro_export]
            // comment
            pub fn not_a_macro() {}
            pub struct Token {
                // interior comment 1
                pub raw: u32,
            }
            pub trait Ops {
                type Item;
                fn run(&self, /* comment */ x: u32) -> Self::Item;
            }
            impl Ops for Token {
                type Item = u32;
                fn run(&self, x: u32) -> Self::Item {
                    self.raw + x
                }
            }
        "#;
        let rust_v2_comments_and_bodies = r#"
            mod private_inner {
                pub fn trapped_in_private_mod() { let _ = 123; }
                impl Send for super::Token {}
                impl super::Token {
                    pub const KIND: u8 = 1;
                    pub type Inner = u16;
                }
                #[macro_export]
                #[allow(unused)]
                /* block comment */
                macro_rules! exported_from_private_mod {
                    () => { 1 };
                }
            }
            #[doc = "macro_export"]
            macro_rules! doc_only_macro {
                () => { 999 };
            }
            #[macro_export]
            pub fn not_a_macro() { let _ = 456; }
            pub struct Token {
                /* interior block comment */
                pub raw: u32,
            }
            pub trait Ops {
                type Item;
                fn run(&self, /* other comment */ x: u32) -> Self::Item;
            }
            impl Ops for Token {
                type Item = u32;
                fn run(&self, x: u32) -> Self::Item {
                    self.raw.wrapping_add(x)
                }
            }
        "#;

        let rsigs = extract_public_signatures(AstLanguage::Rust, rust_v1).join("\n");
        assert!(!rsigs.contains("trapped_in_private_mod"));
        assert!(!rsigs.contains("doc_only_macro"));
        assert!(rsigs.contains("impl Send for super::Token"));
        assert!(rsigs.contains("impl super::Token :: pub const KIND: u8 = 1;"));
        assert!(rsigs.contains("impl super::Token :: pub type Inner = u16;"));
        assert!(rsigs.contains("#[macro_export] macro_rules! exported_from_private_mod"));
        assert!(rsigs.contains("impl Ops for Token :: type Item = u32;"));
        assert!(rsigs.contains("impl Ops for Token :: fn run(&self, x: u32) -> Self::Item"));
        assert_eq!(
            public_api_hash(AstLanguage::Rust, rust_v1),
            public_api_hash(AstLanguage::Rust, rust_v2_comments_and_bodies)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Rust, rust_v1),
            public_api_hash(
                AstLanguage::Rust,
                &rust_v1.replace("impl Send for super::Token {}", "")
            )
        );

        let ts_v1 = r#"
            export abstract class BaseHandler {
                static { /* private static init */ }
                [key: string]: unknown;
                abstract execute(input: string): number;
                run(x: number): number;
                run(x: number | string): number {
                    return Number(x);
                }
                handler = (x: number): number => {
                    return x + 1;
                };
                public tag = "v1";
            }
            export class Empty {}
            export default class {
                ping(): string { return "pong"; }
            }
            export default (x: number): number => { return x * 2; };
            export default function(x: number): number { return x; }
            export default LegacySymbol;
            export const wrapped = ((x: number): number => { return x + 10; });
            export let fnExpr = function(x: number): number { return x; };
            export var legacyArrow = (x: number): number => x + 1;
            export function overload(x: string): void;
            export declare function externalCall(id: string): boolean;
            export { /* comment */ Alpha, Beta };
            export type { PublicType } from "./types";
            export namespace Outer {
                export namespace Inner {
                    export function nsFn(a: number): number { return a; }
                }
            }
            export function angleCast(v: unknown): string {
                return <string>v;
            }
        "#;
        let ts_v2 = r#"
            export abstract class BaseHandler {
                static { console.log("changed static block"); }
                [key: string]: unknown;
                abstract execute(input: string): number;
                run(x: number): number;
                run(x: number | string): number {
                    const n = Number(x);
                    return n + 0;
                }
                handler = (x: number): number => {
                    return x + 999;
                };
                public tag = "v1";
            }
            export class Empty {}
            export default class {
                ping(): string { return "pong2"; }
            }
            export default (x: number): number => { return x * 200; };
            export default function(x: number): number { return x + 99; }
            export default LegacySymbol;
            export const wrapped = ((x: number): number => { return x + 999; });
            export let fnExpr = function(x: number): number { return x + 5; };
            export var legacyArrow = (x: number): number => x + 50;
            export function overload(x: string): void;
            export declare function externalCall(id: string): boolean;
            export { /* different comment */ Alpha, Beta };
            export type { PublicType } from "./types";
            export namespace Outer {
                export namespace Inner {
                    export function nsFn(a: number): number { return a * 1; }
                }
            }
            export function angleCast(v: unknown): string {
                return <string>v;
            }
        "#;

        let tsigs = extract_public_signatures(AstLanguage::TypeScript, ts_v1).join("\n");
        assert!(tsigs.contains(
            "export abstract class BaseHandler :: abstract execute(input: string): number"
        ));
        assert!(tsigs.contains("export abstract class BaseHandler :: [key: string]: unknown"));
        assert!(
            tsigs.contains("export abstract class BaseHandler :: handler = (x: number): number =>")
        );
        assert!(tsigs.contains("export abstract class BaseHandler :: public tag = \"v1\""));
        assert!(!tsigs.contains("static"));
        assert!(tsigs.contains("export class Empty"));
        assert!(tsigs.contains("export default class :: ping(): string"));
        assert!(tsigs.contains("export default (x: number): number =>"));
        assert!(tsigs.contains("export default function(x: number): number"));
        assert!(tsigs.contains("export default LegacySymbol"));
        assert!(tsigs.contains("export const wrapped = ((x: number): number =>"));
        assert!(tsigs.contains("export let fnExpr = function(x: number): number"));
        assert!(tsigs.contains("export var legacyArrow = (x: number): number =>"));
        assert!(tsigs.contains("export function overload(x: string): void"));
        assert!(tsigs.contains("export declare function externalCall(id: string): boolean"));
        assert!(tsigs.contains("export { Alpha, Beta }"));
        assert!(tsigs.contains("export type { PublicType } from \"./types\""));
        assert!(tsigs.contains("export namespace Outer :: export namespace Inner :: export function nsFn(a: number): number"));
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, ts_v1),
            public_api_hash(AstLanguage::TypeScript, ts_v2)
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, ts_v1),
            public_api_hash(
                AstLanguage::TypeScript,
                &ts_v1.replace("nsFn(a: number)", "nsFn(a: string)")
            )
        );

        let tsx_concise_v1 = r#"export const Pill = ({ text }: { text: string }): JSX.Element => <span>{text}</span>;"#;
        let tsx_concise_v2 = r#"export const Pill = ({ text }: { text: string }): JSX.Element => <div>{text}</div>;"#;
        assert_eq!(
            public_api_hash(AstLanguage::Tsx, tsx_concise_v1),
            public_api_hash(AstLanguage::Tsx, tsx_concise_v2)
        );

        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let sample = "pub fn ok() {}";
        let tree = parser.parse(sample, None).unwrap();
        let root = tree.root_node();
        assert_eq!(normalized_range(root, sample.as_bytes(), 3, 3), "");
        assert_eq!(normalized_range(root, sample.as_bytes(), 5, 3), "");
        assert_eq!(
            normalized_range(root, sample.as_bytes(), 0, sample.len() + 50),
            "pub fn ok() {}"
        );
    }

    #[test]
    fn parse_errors_fall_back_to_exact_hash() {
        let broken_rust_v1 = "pub fn ok() {}\npub fn broken( {";
        let broken_rust_v2 = "pub fn ok() {}\npub fn broken( { /* edited */";
        assert_eq!(
            public_api_hash(AstLanguage::Rust, broken_rust_v1),
            format!("exact:{}", sha256_hex(broken_rust_v1.as_bytes()))
        );
        assert_ne!(
            public_api_hash(AstLanguage::Rust, broken_rust_v1),
            public_api_hash(AstLanguage::Rust, broken_rust_v2)
        );

        let broken_ts_v1 = "export function ok(): void {}\nexport const broken = (";
        let broken_ts_v2 = "export function ok(): void {}\nexport const broken = ( /* x */";
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, broken_ts_v1),
            format!("exact:{}", sha256_hex(broken_ts_v1.as_bytes()))
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, broken_ts_v1),
            public_api_hash(AstLanguage::TypeScript, broken_ts_v2)
        );

        let broken_tsx = "export const C = (): JSX.Element => <div";
        assert_eq!(
            public_api_hash(AstLanguage::Tsx, broken_tsx),
            format!("exact:{}", sha256_hex(broken_tsx.as_bytes()))
        );
    }

    #[test]
    fn rust_falls_back_to_exact_for_unsound_constructs() {
        // 1. Item-position macro invocations (braced and semicolon-terminated)
        let bitflags_v1 = r#"
            bitflags::bitflags! {
                pub struct Flags: u32 { const A = 1; }
            }
        "#;
        let bitflags_v2 = r#"
            bitflags::bitflags! {
                pub struct Flags: u32 { const A = 1; const B = 2; }
            }
        "#;
        assert!(public_api_hash(AstLanguage::Rust, bitflags_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, bitflags_v1),
            public_api_hash(AstLanguage::Rust, bitflags_v2)
        );

        let include_proto_v1 = r#"tonic::include_proto!("v1");"#;
        let include_proto_v2 = r#"tonic::include_proto!("v2");"#;
        assert!(public_api_hash(AstLanguage::Rust, include_proto_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, include_proto_v1),
            public_api_hash(AstLanguage::Rust, include_proto_v2)
        );

        let cfg_if_in_priv_mod = r#"
            mod hidden {
                cfg_if::cfg_if! {
                    if #[cfg(unix)] {
                        #[macro_export]
                        macro_rules! m { () => {} }
                    }
                }
            }
        "#;
        assert!(public_api_hash(AstLanguage::Rust, cfg_if_in_priv_mod).starts_with("exact:"));

        let macro_in_impl = r#"
            pub struct S;
            impl S {
                gen_methods!(a);
            }
        "#;
        assert!(public_api_hash(AstLanguage::Rust, macro_in_impl).starts_with("exact:"));

        // Function-body macro invocations (println!, write!, format!) must NOT fall back to exact
        let body_macro_v1 = r#"pub fn log_it() { println!("v1"); }"#;
        let body_macro_v2 = r#"pub fn log_it() { println!("v2"); }"#;
        assert!(!public_api_hash(AstLanguage::Rust, body_macro_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::Rust, body_macro_v1),
            public_api_hash(AstLanguage::Rust, body_macro_v2)
        );

        // 2. foreign_mod_item (extern "C")
        let ffi_v1 = r#"extern "C" { pub fn c_api(x: i32) -> i32; }"#;
        let ffi_v2 = r#"extern "C" { pub fn c_api(x: i64) -> i64; }"#;
        assert!(public_api_hash(AstLanguage::Rust, ffi_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, ffi_v1),
            public_api_hash(AstLanguage::Rust, ffi_v2)
        );

        // 3. extern_crate_declaration (pub extern crate)
        let ext_crate_v1 = r#"pub extern crate alloc as my_alloc;"#;
        let ext_crate_v2 = r#"pub extern crate core as my_alloc;"#;
        assert!(public_api_hash(AstLanguage::Rust, ext_crate_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, ext_crate_v1),
            public_api_hash(AstLanguage::Rust, ext_crate_v2)
        );
        // Private extern crate should not force exact fallback
        let priv_ext_crate_v1 = r#"extern crate alloc; pub fn f() -> u32 { 1 }"#;
        let priv_ext_crate_v2 = r#"extern crate alloc; pub fn f() -> u32 { 2 }"#;
        assert!(!public_api_hash(AstLanguage::Rust, priv_ext_crate_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::Rust, priv_ext_crate_v1),
            public_api_hash(AstLanguage::Rust, priv_ext_crate_v2)
        );

        // 4. impl blocks / FFI / exported macros inside const _: () = { ... }, static, and fn bodies
        let const_impl_v1 = r#"
            pub struct S;
            const _: () = {
                impl S {
                    pub fn generated(&self) -> u32 { 1 }
                }
            };
        "#;
        let const_impl_v2 = r#"
            pub struct S;
            const _: () = {
                impl S {
                    pub fn generated(&self) -> u64 { 1 }
                }
            };
        "#;
        assert!(public_api_hash(AstLanguage::Rust, const_impl_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, const_impl_v1),
            public_api_hash(AstLanguage::Rust, const_impl_v2)
        );
        let fn_nested_impl = r#"fn hidden() { struct T; impl T {} }"#;
        assert!(public_api_hash(AstLanguage::Rust, fn_nested_impl).starts_with("exact:"));
        let static_nested_ffi = r#"static _X: () = { extern "C" { fn c_fn(); } };"#;
        assert!(public_api_hash(AstLanguage::Rust, static_nested_ffi).starts_with("exact:"));
        let const_nested_macro_export = r#"
            const _: () = {
                // inner comment
                #[macro_export]
                macro_rules! hidden_export { () => {} }
            };
        "#;
        assert!(
            public_api_hash(AstLanguage::Rust, const_nested_macro_export).starts_with("exact:")
        );

        // 5. pub const fn (both exact fallback on public_api_hash and full body in signatures)
        let const_fn_v1 = r#"
            const fn helper() -> usize { 4 }
            pub const fn buf_len() -> usize { helper() }
        "#;
        let const_fn_v2 = r#"
            const fn helper() -> usize { 8 }
            pub const fn buf_len() -> usize { helper() }
        "#;
        assert!(public_api_hash(AstLanguage::Rust, const_fn_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, const_fn_v1),
            public_api_hash(AstLanguage::Rust, const_fn_v2)
        );
        let const_fn_sigs = extract_public_signatures(
            AstLanguage::Rust,
            "pub const fn calc(x: u32) -> u32 { x + 1 }",
        )
        .join("\n");
        assert!(const_fn_sigs.contains("x + 1"));

        let impl_const_fn = r#"
            pub struct K;
            impl K {
                pub const fn size() -> usize { 16 }
                const fn priv_size() -> usize { 8 }
            }
        "#;
        assert!(public_api_hash(AstLanguage::Rust, impl_const_fn).starts_with("exact:"));
        let impl_const_sigs =
            extract_public_signatures(AstLanguage::Rust, impl_const_fn).join("\n");
        assert!(impl_const_sigs.contains("pub const fn size() -> usize { 16 }"));
        assert!(!impl_const_sigs.contains("priv_size"));

        let impl_const_nested = r#"
            pub struct K;
            impl K {
                pub const BAD: () = {
                    impl K {
                        pub fn extra(&self) {}
                    }
                };
            }
        "#;
        assert!(public_api_hash(AstLanguage::Rust, impl_const_nested).starts_with("exact:"));

        // `pub async fn` leaks Send/Sync auto-traits via its opaque future -> exact fallback (#68).
        let async_unsafe_v1 = r#"
            pub async unsafe fn run_async() -> u32 {
                macro_rules! local_only { () => { 1 }; }
                local_only!()
            }
        "#;
        let async_unsafe_v2 = r#"
            pub async unsafe fn run_async() -> u32 {
                macro_rules! local_only { () => { 999 }; }
                local_only!()
            }
        "#;
        assert!(public_api_hash(AstLanguage::Rust, async_unsafe_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, async_unsafe_v1),
            public_api_hash(AstLanguage::Rust, async_unsafe_v2)
        );

        // Non-const, non-async `unsafe` modifier and local non-exported macro_rules! inside fn body
        // must NOT trigger exact fallback.
        let sync_unsafe_v1 = r#"
            pub unsafe fn run_sync() -> u32 {
                macro_rules! local_only { () => { 1 }; }
                local_only!()
            }
        "#;
        let sync_unsafe_v2 = r#"
            pub unsafe fn run_sync() -> u32 {
                macro_rules! local_only { () => { 999 }; }
                local_only!()
            }
        "#;
        assert!(!public_api_hash(AstLanguage::Rust, sync_unsafe_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::Rust, sync_unsafe_v1),
            public_api_hash(AstLanguage::Rust, sync_unsafe_v2)
        );

        // 6. pub use re-exports from local/private modules or items
        let local_mod_reexport_v1 = r#"
            mod inner {
                pub struct Secret { pub x: i32 }
            }
            pub use inner::Secret;
        "#;
        let local_mod_reexport_v2 = r#"
            mod inner {
                pub struct Secret { pub x: u64 }
            }
            pub use inner::Secret;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, local_mod_reexport_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, local_mod_reexport_v1),
            public_api_hash(AstLanguage::Rust, local_mod_reexport_v2)
        );

        // pub use via crate:: pointing to a local item/struct in this file
        let crate_local_struct_reexport = r#"
            struct HiddenType(u32);
            pub use crate::HiddenType;
        "#;
        assert!(
            public_api_hash(AstLanguage::Rust, crate_local_struct_reexport).starts_with("exact:")
        );

        // pub use via private `use` aliases (scoped_identifier, use_as_clause, scoped_use_list, use_list)
        let priv_use_scoped = r#"
            use other::LocalSub;
            pub use LocalSub::Exported;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, priv_use_scoped).starts_with("exact:"));

        let priv_use_alias = r#"
            use other::RealSub as AliasedSub;
            pub use AliasedSub::Exported;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, priv_use_alias).starts_with("exact:"));

        let priv_use_scoped_list = r#"
            use other::{FirstSub, SecondSub};
            pub use FirstSub::Exported;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, priv_use_scoped_list).starts_with("exact:"));

        let priv_use_list = r#"
            use {other::AlphaSub, another::BetaSub};
            pub use BetaSub::Exported;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, priv_use_list).starts_with("exact:"));

        let self_reexport = r#"
            struct Local(u32);
            pub use self::Local as PublicLocal;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, self_reexport).starts_with("exact:"));

        let super_reexport = r#"
            struct Local(u32);
            pub mod sub {
                pub use super::Local as PublicLocal;
            }
        "#;
        assert!(public_api_hash(AstLanguage::Rust, super_reexport).starts_with("exact:"));

        let bare_reexport = r#"
            use other::{Alpha, Beta as Renamed};
            pub use Renamed;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, bare_reexport).starts_with("exact:"));

        let bare_as_reexport = r#"
            pub use UnresolvedIdent as PublicAlias;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, bare_as_reexport).starts_with("exact:"));

        let bare_list_reexport = r#"
            pub use {crate::ext::One, crate::ext::Two};
        "#;
        assert!(public_api_hash(AstLanguage::Rust, bare_list_reexport).starts_with("exact:"));

        let wildcard_reexport = r#"
            pub use crate::prelude::*;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, wildcard_reexport).starts_with("exact:"));

        let crate_local_mod_reexport = r#"
            mod inner;
            pub use crate::inner::Item;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, crate_local_mod_reexport).starts_with("exact:"));

        let ext_crate_reexport = r#"
            extern crate my_dep as dep_alias;
            pub use dep_alias::Exported;
        "#;
        assert!(public_api_hash(AstLanguage::Rust, ext_crate_reexport).starts_with("exact:"));

        // External crate pub use with `as` alias whose alias happens to match a local name is still safe
        let ext_as_local_alias_v1 = r#"
            fn LocalName() {}
            pub use crate::ext::Remote as LocalName;
        "#;
        let ext_as_local_alias_v2 = r#"
            fn LocalName() { let _ = 1; }
            pub use crate::ext::Remote as LocalName;
        "#;
        assert!(!public_api_hash(AstLanguage::Rust, ext_as_local_alias_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::Rust, ext_as_local_alias_v1),
            public_api_hash(AstLanguage::Rust, ext_as_local_alias_v2)
        );
    }

    #[test]
    fn rust_attributes_macro_export_args_and_inline_mod_qualification() {
        // Attributes (outer + inner + proc-macro + FFI symbol exports + impl member attrs)
        let attr_base = r#"
            #![no_std]
            #[derive(Debug)]
            #[repr(C)]
            #[non_exhaustive]
            pub struct Header {
                pub len: u16,
            }
            #[cfg(feature = "extra")]
            #[my_proc_macro(v1)]
            pub fn run() {}
            #[no_mangle]
            extern "C" fn abi_hook() {}
            #[export_name = "custom_sym"]
            fn aliased_abi() {}
            #[no_mangle]
            static ABI_DATA: u32 = 1;
            #[cfg(unix)]
            impl Header {
                #![allow(unused)]
                #[inline]
                pub fn len(&self) -> u16 { self.len }
                #[allow(dead_code)]
                pub const TAG: u8 = 1;
                fn priv_m(&self) {}
            }
        "#;
        let base_h = public_api_hash(AstLanguage::Rust, attr_base);
        assert!(!base_h.starts_with("exact:"));

        for variant in [
            attr_base.replace("#![no_std]", "#![cfg(unix)]"),
            attr_base.replace("#[derive(Debug)]", "#[derive(Debug, Clone)]"),
            attr_base.replace("#[repr(C)]", "#[repr(transparent)]"),
            attr_base.replace("#[non_exhaustive]", ""),
            attr_base.replace("feature = \"extra\"", "feature = \"other\""),
            attr_base.replace("my_proc_macro(v1)", "my_proc_macro(v2)"),
            attr_base.replace("abi_hook()", "abi_hook_v2()"),
            attr_base.replace("custom_sym", "custom_sym_v2"),
            attr_base.replace("ABI_DATA: u32 = 1", "ABI_DATA: u32 = 2"),
            attr_base.replace("#[cfg(unix)]", "#[cfg(windows)]"),
            attr_base.replace("#![allow(unused)]", "#![allow(clippy::all)]"),
            attr_base.replace("#[inline]", "#[inline(always)]"),
            attr_base.replace("#[allow(dead_code)]", ""),
        ] {
            assert_ne!(base_h, public_api_hash(AstLanguage::Rust, &variant));
        }

        // Private item attributes must NOT affect public_api_hash
        let priv_attr_v1 = r#"
            #[derive(Debug)]
            struct Priv { a: u8 }
            mod priv_m {
                #![allow(unused)]
                pub fn hidden() {}
            }
            pub fn api() -> u8 { 1 }
        "#;
        let priv_attr_v2 = r#"
            #[derive(Debug, Clone)]
            struct Priv { a: u16 }
            mod priv_m {
                #![deny(warnings)]
                pub fn hidden() { let _ = 1; }
            }
            pub fn api() -> u8 { 2 }
        "#;
        assert_eq!(
            public_api_hash(AstLanguage::Rust, priv_attr_v1),
            public_api_hash(AstLanguage::Rust, priv_attr_v2)
        );

        // #[macro_export(local_inner_macros)] with token-tree arguments; value attr is NOT macro_export
        let mac_args_v1 = r#"
            #[macro_export(local_inner_macros)]
            macro_rules! inner_mac {
                () => { helper!() };
            }
            #[macro_export = "not_valid_export"]
            macro_rules! ignored_mac {
                () => { 1 };
            }
        "#;
        let mac_args_v2 = r#"
            #[macro_export]
            macro_rules! inner_mac {
                () => { helper!() };
            }
            #[macro_export = "not_valid_export"]
            macro_rules! ignored_mac {
                () => { 2 };
            }
        "#;
        let mac_sigs = extract_public_signatures(AstLanguage::Rust, mac_args_v1).join("\n");
        assert!(mac_sigs.contains("macro_rules! inner_mac"));
        assert!(mac_sigs.contains("local_inner_macros"));
        assert!(!mac_sigs.contains("ignored_mac"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, mac_args_v1),
            public_api_hash(AstLanguage::Rust, mac_args_v2)
        );

        // Inline pub mod qualification (moving/renaming pub mod v1 <-> v2, nested mods, empty mods)
        let mod_v1 = r#"
            pub mod v1 {
                pub fn endpoint() -> u32 { 1 }
                pub mod nested {
                    pub struct Req { pub id: u32 }
                }
            }
            pub mod empty_a {}
        "#;
        let mod_v2 = r#"
            pub mod v2 {
                pub fn endpoint() -> u32 { 1 }
                pub mod nested {
                    pub struct Req { pub id: u32 }
                }
            }
            pub mod empty_a {}
        "#;
        let mod_empty_renamed = r#"
            pub mod v1 {
                pub fn endpoint() -> u32 { 1 }
                pub mod nested {
                    pub struct Req { pub id: u32 }
                }
            }
            pub mod empty_b {}
        "#;
        let mod_sigs = extract_public_signatures(AstLanguage::Rust, mod_v1).join("\n");
        assert!(mod_sigs.contains("mod v1::"));
        assert!(mod_sigs.contains("mod v1::nested::"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, mod_v1),
            public_api_hash(AstLanguage::Rust, mod_v2)
        );
        assert_ne!(
            public_api_hash(AstLanguage::Rust, mod_v1),
            public_api_hash(AstLanguage::Rust, mod_empty_renamed)
        );
    }

    #[test]
    fn typescript_falls_back_to_exact_for_inferred_types_and_indirect_exports() {
        // 1. Exported function without explicit return_type
        let fn_inferred_v1 = r#"export function calc(x: number) { return x + 1; }"#;
        let fn_inferred_v2 = r#"export function calc(x: number) { return String(x); }"#;
        assert!(public_api_hash(AstLanguage::TypeScript, fn_inferred_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, fn_inferred_v1),
            public_api_hash(AstLanguage::TypeScript, fn_inferred_v2)
        );

        let gen_inferred = r#"export function* seq(n: number) { yield n; }"#;
        assert!(public_api_hash(AstLanguage::TypeScript, gen_inferred).starts_with("exact:"));

        // 2. Exported arrow functions and default functions without return_type
        let arrow_inferred_v1 = r#"export const fnArrow = (x: number) => x + 1;"#;
        let arrow_inferred_v2 = r#"export const fnArrow = (x: number) => String(x);"#;
        assert!(public_api_hash(AstLanguage::TypeScript, arrow_inferred_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, arrow_inferred_v1),
            public_api_hash(AstLanguage::TypeScript, arrow_inferred_v2)
        );

        let default_arrow_inferred = r#"export default (x: number) => x * 2;"#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, default_arrow_inferred).starts_with("exact:")
        );

        let default_fn_inferred = r#"export default function(x: number) { return x; }"#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, default_fn_inferred).starts_with("exact:")
        );

        let tsx_inferred = r#"export const Tag = ({ n }: { n: number }) => <span>{n}</span>;"#;
        assert!(public_api_hash(AstLanguage::Tsx, tsx_inferred).starts_with("exact:"));

        // Explicit declarator type annotation on arrow function stays AST-cuttable
        let typed_var_arrow_v1 =
            r#"export const fnTyped: (x: number) => number = (x) => { return x + 1; };"#;
        let typed_var_arrow_v2 = r#"export const fnTyped: (x: number) => number = (x) => { const y = x + 2; return y; };"#;
        assert!(
            !public_api_hash(AstLanguage::TypeScript, typed_var_arrow_v1).starts_with("exact:")
        );
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, typed_var_arrow_v1),
            public_api_hash(AstLanguage::TypeScript, typed_var_arrow_v2)
        );

        // 3. Class methods without return_type (but constructors & setters must NOT force exact)
        let method_inferred_v1 = r#"
            export class Store {
                get count() { return 1; }
                compute(x: number) { return x; }
            }
        "#;
        let method_inferred_v2 = r#"
            export class Store {
                get count() { return "one"; }
                compute(x: number) { return x; }
            }
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, method_inferred_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, method_inferred_v1),
            public_api_hash(AstLanguage::TypeScript, method_inferred_v2)
        );

        let field_arrow_inferred = r#"
            export class Handler {
                onEvent = (x: number) => x + 1;
            }
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, field_arrow_inferred).starts_with("exact:")
        );

        let field_call_inferred_v1 = r#"
            function makeVal() { return 1; }
            export class Box {
                public value = makeVal();
            }
        "#;
        let field_call_inferred_v2 = r#"
            function makeVal() { return "changed"; }
            export class Box {
                public value = makeVal();
            }
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, field_call_inferred_v1).starts_with("exact:")
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, field_call_inferred_v1),
            public_api_hash(AstLanguage::TypeScript, field_call_inferred_v2)
        );

        // Constructors and setters cannot have return types in TS; private unannotated methods are internal
        let ctor_setter_priv_v1 = r#"
            export class Account {
                private _bal: number = 0;
                constructor(init: number) { this._bal = init; }
                set balance(v: number) { this._bal = v; }
                get balance(): number { return this._bal; }
                private helper(x: number) { return x + 1; }
            }
        "#;
        let ctor_setter_priv_v2 = r#"
            export class Account {
                private _bal: number = 0;
                constructor(init: number) { this._bal = init * 2; }
                set balance(v: number) { this._bal = Math.max(0, v); }
                get balance(): number { return this._bal + 0; }
                private helper(x: number) { return String(x); }
            }
        "#;
        assert!(
            !public_api_hash(AstLanguage::TypeScript, ctor_setter_priv_v1).starts_with("exact:")
        );
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, ctor_setter_priv_v1),
            public_api_hash(AstLanguage::TypeScript, ctor_setter_priv_v2)
        );

        // 4. Exported variables without/with explicit type annotations (including no-initializer `let`)
        let typed_no_init = r#"export let uninitializedTyped: number;"#;
        assert!(!public_api_hash(AstLanguage::TypeScript, typed_no_init).starts_with("exact:"));
        let untyped_no_init = r#"export let uninitializedUntyped;"#;
        assert!(public_api_hash(AstLanguage::TypeScript, untyped_no_init).starts_with("exact:"));

        let var_inferred_v1 = r#"
            function makeCfg() { return { port: 8080 }; }
            export const CFG = makeCfg();
        "#;
        let var_inferred_v2 = r#"
            function makeCfg() { return { port: "8080" }; }
            export const CFG = makeCfg();
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, var_inferred_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, var_inferred_v1),
            public_api_hash(AstLanguage::TypeScript, var_inferred_v2)
        );

        // 5. Indirect exports where local non-exported symbol may change
        let export_clause_v1 = r#"
            interface Foo { a: number; }
            export { Foo };
        "#;
        let export_clause_v2 = r#"
            interface Foo { a: string; }
            export { Foo };
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, export_clause_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, export_clause_v1),
            public_api_hash(AstLanguage::TypeScript, export_clause_v2)
        );

        let local_fn_indirect = r#"
            function localFn(): number { return 1; }
            export { localFn };
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, local_fn_indirect).starts_with("exact:"));

        let local_import_alias_indirect = r#"
            import LocalAlias = External.Thing;
            export { LocalAlias };
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, local_import_alias_indirect)
                .starts_with("exact:")
        );

        let local_var_default = r#"
            const localVal = 1;
            export default localVal;
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, local_var_default).starts_with("exact:"));

        let destructured_renamed = r#"
            const { a: renamedVar } = make();
            export { renamedVar };
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, destructured_renamed).starts_with("exact:")
        );
        let destructured_shorthand_default = r#"
            const { shorthandVar = 1 } = make();
            export { shorthandVar };
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, destructured_shorthand_default)
                .starts_with("exact:")
        );
        let destructured_array_default = r#"
            const [firstVar = 1] = list();
            export { firstVar };
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, destructured_array_default)
                .starts_with("exact:")
        );
        let destructured_rest = r#"
            const [...restVars] = list();
            export { restVars };
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, destructured_rest).starts_with("exact:"));

        let export_type_clause_v1 = r#"
            type Bar = { ok: boolean };
            export type { Bar as PublicBar };
        "#;
        let export_type_clause_v2 = r#"
            type Bar = { ok: number };
            export type { Bar as PublicBar };
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, export_type_clause_v1).starts_with("exact:")
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, export_type_clause_v1),
            public_api_hash(AstLanguage::TypeScript, export_type_clause_v2)
        );

        let export_default_local_v1 = r#"
            class LocalWidget { id(): number { return 1; } }
            export default LocalWidget;
        "#;
        let export_default_local_v2 = r#"
            class LocalWidget { id(): string { return "1"; } }
            export default LocalWidget;
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, export_default_local_v1).starts_with("exact:")
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, export_default_local_v1),
            public_api_hash(AstLanguage::TypeScript, export_default_local_v2)
        );

        let export_default_expr = r#"export default createApp();"#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, export_default_expr).starts_with("exact:")
        );

        let export_eq_v1 = r#"
            const Api = { version: 1 };
            export = Api;
        "#;
        let export_eq_v2 = r#"
            const Api = { version: "1" };
            export = Api;
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, export_eq_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, export_eq_v1),
            public_api_hash(AstLanguage::TypeScript, export_eq_v2)
        );
        let export_eq_sigs =
            extract_public_signatures(AstLanguage::TypeScript, export_eq_v1).join("\n");
        assert!(export_eq_sigs.contains("export = Api"));

        // Local non-exported type / namespace / base class / typeof value referenced in exported signature
        let local_type_ref_v1 = r#"
            type SecretId = string;
            export function lookup(id: SecretId): void {}
        "#;
        let local_type_ref_v2 = r#"
            type SecretId = number;
            export function lookup(id: SecretId): void {}
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, local_type_ref_v1).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, local_type_ref_v1),
            public_api_hash(AstLanguage::TypeScript, local_type_ref_v2)
        );

        let local_nested_type_ref = r#"
            namespace PrivNs { export type T = string; }
            export function fnNs(x: PrivNs.T): void {}
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, local_nested_type_ref).starts_with("exact:")
        );

        let local_extends_ref = r#"
            class PrivBase {}
            export class PubSub extends PrivBase {}
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, local_extends_ref).starts_with("exact:"));

        let local_typeof_ref = r#"
            const privCfg = { k: 1 };
            export function fnTypeof(x: typeof privCfg): void {}
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, local_typeof_ref).starts_with("exact:"));

        // Unreferenced local types (even used inside function body!) and external base classes stay AST-cuttable
        let unref_local_v1 = r#"
            interface UnusedInternal { x: number; }
            type BodyOnly = { a: number };
            class UnusedBase {}
            const val = 1;
            export class PubExt extends ExternalBase {
                public check(val: string): number {
                    const b: BodyOnly = { a: val.length };
                    return b.a;
                }
            }
            export function pubFn(val: string): number { return val.length; }
        "#;
        let unref_local_v2 = r#"
            interface UnusedInternal { x: string; }
            type BodyOnly = { a: string };
            class UnusedBase {}
            const val = 2;
            export class PubExt extends ExternalBase {
                public check(val: string): number {
                    const b: BodyOnly = { a: String(val.length) };
                    return b.a.length;
                }
            }
            export function pubFn(val: string): number { return val.length + 1; }
        "#;
        assert!(!public_api_hash(AstLanguage::TypeScript, unref_local_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, unref_local_v1),
            public_api_hash(AstLanguage::TypeScript, unref_local_v2)
        );
    }

    #[test]
    fn typescript_preserves_private_ctor_decorators_modules_import_alias_and_dts() {
        // 1. private constructor(...) MUST NOT be stripped
        let priv_ctor_v1 = r#"
            export class Singleton {
                private secret: number = 1;
                private constructor(seed: number) { this.secret = seed; }
                private helper(): void {}
            }
        "#;
        let priv_ctor_v2_body = r#"
            export class Singleton {
                private secret: number = 99;
                private constructor(seed: number) { this.secret = seed + 1; }
                private helper(): void { console.log("hi"); }
            }
        "#;
        let priv_ctor_v3_public = r#"
            export class Singleton {
                private secret: number = 1;
                public constructor(seed: number) { this.secret = seed; }
                private helper(): void {}
            }
        "#;
        let ctor_sigs = extract_public_signatures(AstLanguage::TypeScript, priv_ctor_v1).join("\n");
        assert!(ctor_sigs.contains("private constructor(seed: number)"));
        assert!(!ctor_sigs.contains("secret"));
        assert!(!ctor_sigs.contains("helper"));
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, priv_ctor_v1),
            public_api_hash(AstLanguage::TypeScript, priv_ctor_v2_body)
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, priv_ctor_v1),
            public_api_hash(AstLanguage::TypeScript, priv_ctor_v3_public)
        );

        // 2. Decorators on exported classes, class methods, and class fields
        let deco_v1 = r#"
            @Controller("/v1")
            export class Api {
                @Inject("db")
                public readonly db: string = "a";

                @Get("/users")
                public list(): string[] { return []; }

                @InternalOnly
                private secretMethod(): void {}
            }
            export @Sealed class Alt {
                @Memoize
                compute(): number { return 1; }
            }
        "#;
        let deco_sigs = extract_public_signatures(AstLanguage::TypeScript, deco_v1).join("\n");
        assert!(deco_sigs.contains("@Controller(\"/v1\")"));
        assert!(deco_sigs.contains("@Inject(\"db\")"));
        assert!(deco_sigs.contains("@Get(\"/users\")"));
        assert!(deco_sigs.contains("@Sealed"));
        assert!(deco_sigs.contains("@Memoize"));
        assert!(!deco_sigs.contains("@InternalOnly"));

        let base_deco_h = public_api_hash(AstLanguage::TypeScript, deco_v1);
        assert!(!base_deco_h.starts_with("exact:"));
        for variant in [
            deco_v1.replace("@Controller(\"/v1\")", "@Controller(\"/v2\")"),
            deco_v1.replace("@Inject(\"db\")", "@Inject(\"cache\")"),
            deco_v1.replace("@Get(\"/users\")", "@Post(\"/users\")"),
            deco_v1.replace("@Sealed", "@Frozen"),
            deco_v1.replace("@Memoize", "@Deprecated"),
        ] {
            assert_ne!(
                base_deco_h,
                public_api_hash(AstLanguage::TypeScript, &variant)
            );
        }

        // Private method decorator edits must NOT change public_api_hash
        let deco_priv_changed = deco_v1.replace("@InternalOnly", "@ChangedInternal");
        assert_eq!(
            base_deco_h,
            public_api_hash(AstLanguage::TypeScript, &deco_priv_changed)
        );

        // 3. `export module Foo` and `export import X = Y.Z`
        let mod_alias_v1 = r#"
            namespace OtherLocalNs { export const z = 1; }
            export module Legacy {
                export function ping(): string { return "pong"; }
            }
            export import Alias = External.Sub.Item;
        "#;
        let mod_alias_v2_body = r#"
            namespace OtherLocalNs { export const z = 2; }
            export module Legacy {
                export function ping(): string { return "pong2"; }
            }
            export import Alias = External.Sub.Item;
        "#;
        let ma_sigs = extract_public_signatures(AstLanguage::TypeScript, mod_alias_v1).join("\n");
        assert!(ma_sigs.contains("export module Legacy :: export function ping(): string"));
        assert!(ma_sigs.contains("export import Alias = External.Sub.Item"));
        assert!(!public_api_hash(AstLanguage::TypeScript, mod_alias_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, mod_alias_v1),
            public_api_hash(AstLanguage::TypeScript, mod_alias_v2_body)
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, mod_alias_v1),
            public_api_hash(
                AstLanguage::TypeScript,
                &mod_alias_v1.replace("External.Sub.Item", "External.Sub.Other")
            )
        );

        // Local namespace import alias falls back to exact
        let local_import_alias = r#"
            namespace InternalNs { export const x = 1; }
            export import Pub = InternalNs.x;
        "#;
        assert!(public_api_hash(AstLanguage::TypeScript, local_import_alias).starts_with("exact:"));

        // 4. `.d.ts` / top-level ambient `declare` declarations
        let dts_v1 = r#"
            declare function boot(mode: string): void;
            declare interface Config { port: number; }
            declare class Runtime {
                private constructor();
                run(): Promise<void>;
            }
            declare type Mode = "dev" | "prod";
            declare const BUILD_ID: string;
            declare let counter: number;
            declare var legacyFlag: boolean;
            declare module "custom-sdk" {
                export function init(): void;
            }
            declare namespace LegacyGlobal {
                export interface Opts { strict: boolean; }
            }
            declare global {
                interface Window { __sumex?: boolean; }
            }
        "#;
        let dts_v2_comments = format!("// header comment\n{dts_v1}\n/* footer */");
        let dts_sigs = extract_public_signatures(AstLanguage::TypeScript, dts_v1).join("\n");
        for expected in [
            "declare function boot(mode: string): void",
            "declare interface Config",
            "declare class Runtime",
            "declare type Mode",
            "declare const BUILD_ID: string",
            "declare let counter: number",
            "declare var legacyFlag: boolean",
            "declare module \"custom-sdk\"",
            "declare namespace LegacyGlobal",
            "declare global",
        ] {
            assert!(
                dts_sigs.contains(expected),
                "missing {expected} in:\n{dts_sigs}"
            );
        }
        let dts_h = public_api_hash(AstLanguage::TypeScript, dts_v1);
        assert!(!dts_h.starts_with("exact:"));
        assert_eq!(
            dts_h,
            public_api_hash(AstLanguage::TypeScript, &dts_v2_comments)
        );
        for variant in [
            dts_v1.replace("mode: string", "mode: number"),
            dts_v1.replace("port: number", "port: string"),
            dts_v1.replace("private constructor();", "constructor();"),
            dts_v1.replace("\"prod\"", "\"staging\""),
            dts_v1.replace("BUILD_ID: string", "BUILD_ID: number"),
            dts_v1.replace("counter: number", "counter: bigint"),
            dts_v1.replace("legacyFlag: boolean", "legacyFlag: string"),
            dts_v1.replace("init(): void", "init(opt: boolean): void"),
            dts_v1.replace("strict: boolean", "strict: number"),
            dts_v1.replace("__sumex?: boolean", "__sumex?: string"),
        ] {
            assert_ne!(dts_h, public_api_hash(AstLanguage::TypeScript, &variant));
        }
    }

    #[test]
    fn normalize_ws_preserves_literal_whitespace_and_normalizes_code() {
        // Direct normalize_ws unit checks (including comments, escaped quotes, unclosed literals, idents)
        assert_eq!(
            normalize_ws("pub  const   S: &str  =  \"a  b\";"),
            "pub const S: &str = \"a  b\";"
        );
        assert_ne!(
            normalize_ws("pub const S: &str = \"a  b\";"),
            normalize_ws("pub const S: &str = \"a b\";")
        );
        assert_eq!(
            normalize_ws("pub  const  ESC: &str  =  \"a  \\\"  \\\\\";"),
            "pub const ESC: &str = \"a  \\\"  \\\\\";"
        );
        assert_eq!(
            normalize_ws("let  s  =  \"unclosed  tail"),
            "let s = \"unclosed  tail"
        );
        assert_eq!(
            normalize_ws("pub  const  RAW: &str  =  r##\"a  \"#  b\"##;"),
            "pub const RAW: &str = r##\"a  \"#  b\"##;"
        );
        assert_eq!(
            normalize_ws(
                "let  r0  =  r\"x  y\";  let  cr0  =  cr#\"p  q\"#;  let  un  =  r#\"a  b"
            ),
            "let r0 = r\"x  y\"; let cr0 = cr#\"p  q\"#; let un = r#\"a  b"
        );
        assert_eq!(
            normalize_ws("cr\"a  b\"   cr#\"x  \\\"  y\"#"),
            "cr\"a  b\" cr#\"x  \\\"  y\"#"
        );
        assert_eq!(
            normalize_ws("ident_r\"a  \\\"  b\"  ident_2"),
            "ident_r\"a  \\\"  b\" ident_2"
        );
        assert_eq!(
            normalize_ws("pub  const  C: char  =  ' ';"),
            "pub const C: char = ' ';"
        );
        assert_eq!(normalize_ws("'🦀'   x"), "'🦀' x");
        assert_eq!(normalize_ws("'🦀'\t'"), "'🦀' '");
        assert_eq!(normalize_ws("'''\t'"), "'''\t'");
        assert_eq!(normalize_ws("'\\x\n  ' '"), "'\\x ' '");
        assert_eq!(normalize_ws("'\\u{20}'\t'"), "'\\u{20}' '");
        assert_ne!(
            normalize_ws("pub const C: char = ' ';"),
            normalize_ws("pub const C: char = '\t';")
        );
        assert_eq!(
            normalize_ws("pub  const  ESC_C: char  =  '\\'';"),
            "pub const ESC_C: char = '\\'';"
        );
        assert_eq!(
            normalize_ws("'\\x\n  'a  '\n  'b  ''  '\\u{20}'  '\\"),
            "'\\x 'a ' 'b '' '\\u{20}' '\\"
        );
        assert_eq!(
            normalize_ws("export  const  T: string  =  `a  b`   +   `c  d`;"),
            "export const T: string = `a  b` + `c  d`;"
        );
        assert_eq!(normalize_ws("`\\`  a`   +   `b`"), "`\\`  a` + `b`");
        assert_ne!(
            normalize_ws("export const T: string = `a  b`;"),
            normalize_ws("export const T: string = `a b`;")
        );
        assert_eq!(
            normalize_ws(
                "export  const  T2: string  =  `a  \\`  $z  ${  x  +  {  k:  1  }  }  b`;"
            ),
            "export const T2: string = `a  \\`  $z  ${ x + { k: 1 } }  b`;"
        );
        assert_eq!(
            normalize_ws("`unclosed  ${  a  +  b"),
            "`unclosed  ${ a + b"
        );
        assert_eq!(
            normalize_ws("pub  fn  r#match<'a,  'b>(x: &'a  str,  y: &'b  str) -> &'a  str"),
            "pub fn r#match<'a, 'b>(x: &'a str, y: &'b str) -> &'a str"
        );

        // Leading comment and comment between adjacent tokens with no spaces
        assert_eq!(
            public_api_hash(AstLanguage::Rust, "/* lead */pub fn/*mid*/ok() {}"),
            public_api_hash(AstLanguage::Rust, "pub fn ok() {}")
        );
        assert_ne!(
            public_api_hash(AstLanguage::Rust, "pub fn/*mid*/ok() {}"),
            public_api_hash(AstLanguage::Rust, "pub fnok() {}")
        );

        // End-to-end public_api_hash checks for Rust literals + lifetimes + raw idents
        let rust_str_a = r#"pub const MSG: &str = "a  b";"#;
        let rust_str_b = r#"pub const MSG: &str = "a b";"#;
        assert_ne!(
            public_api_hash(AstLanguage::Rust, rust_str_a),
            public_api_hash(AstLanguage::Rust, rust_str_b)
        );

        let rust_raw_a = r##"pub const RAW: &str = r#"a  /* keep */  b"#;"##;
        let rust_raw_b = r##"pub const RAW: &str = r#"a /* keep */ b"#;"##;
        assert_ne!(
            public_api_hash(AstLanguage::Rust, rust_raw_a),
            public_api_hash(AstLanguage::Rust, rust_raw_b)
        );

        let rust_bytes_a =
            r##"pub const BYTES: &[u8] = br#"x  y"#; pub const C: &CStr = c"p  q";"##;
        let rust_bytes_b = r##"pub const BYTES: &[u8] = br#"x y"#; pub const C: &CStr = c"p  q";"##;
        assert_ne!(
            public_api_hash(AstLanguage::Rust, rust_bytes_a),
            public_api_hash(AstLanguage::Rust, rust_bytes_b)
        );

        let rust_char_space = "pub const SP: char = ' ';";
        let rust_char_tab = "pub const SP: char = '\t';";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, rust_char_space),
            public_api_hash(AstLanguage::Rust, rust_char_tab)
        );

        let rust_lt_v1 = "pub fn r#type<'a,  'b>(x: &'a  str,  y: &'b  str) -> &'a str { x }";
        let rust_lt_v2 = "pub fn r#type<'a, 'b>(x: &'a str, y: &'b str) -> &'a str { y; x }";
        assert_eq!(
            public_api_hash(AstLanguage::Rust, rust_lt_v1),
            public_api_hash(AstLanguage::Rust, rust_lt_v2)
        );

        // End-to-end public_api_hash checks for TypeScript literals + template literal types
        let ts_dq_a = r#"export const GREETING: string = "a  b";"#;
        let ts_dq_b = r#"export const GREETING: string = "a b";"#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, ts_dq_a),
            public_api_hash(AstLanguage::TypeScript, ts_dq_b)
        );

        let ts_sq_a = r#"export type Tag = 'a  b';"#;
        let ts_sq_b = r#"export type Tag = 'a b';"#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, ts_sq_a),
            public_api_hash(AstLanguage::TypeScript, ts_sq_b)
        );

        let ts_tpl_a = "export type Route = `GET  /${string}`;";
        let ts_tpl_b = "export type Route = `GET /${string}`;";
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, ts_tpl_a),
            public_api_hash(AstLanguage::TypeScript, ts_tpl_b)
        );

        let ts_tpl_val_a = "export const MSG: string = `hi  ${ /* c1 */ \"a  b\" }  bye`;";
        let ts_tpl_val_b = "export const MSG: string = `hi  ${ /* c2 */ \"a  b\" }  bye`;";
        let ts_tpl_val_c = "export const MSG: string = `hi ${ \"a  b\" } bye`;";
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, ts_tpl_val_a),
            public_api_hash(AstLanguage::TypeScript, ts_tpl_val_b)
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, ts_tpl_val_a),
            public_api_hash(AstLanguage::TypeScript, ts_tpl_val_c)
        );
    }

    #[test]
    fn issue_168_rust_tracks_referenced_private_use_type_const_const_fn_and_excludes_unused() {
        let base = r#"
            use crate::v1::UserId;
            use crate::v1::UserRepo as RepoAlias;
            use crate::prelude::*;
            use crate::unused_mod::UnusedType;
            use std::collections::HashMap;

            type LocalId = UserId;
            type UnusedAlias = u64;
            type BodyOnlyAlias = String;

            const SEED: usize = 4;
            const UNUSED_CONST: usize = 99;
            const _: () = { const HIDDEN: usize = 1; };

            const fn calc_len(n: usize) -> usize { n + SEED }
            const fn unused_cf() -> usize { 7 }

            pub struct Packet<const N: usize = SEED> {
                pub id: LocalId,
                pub data: [u8; calc_len(2)],
            }
            pub fn fetch(repo: RepoAlias, extra: PreludeType, unused_cf: u32) -> u32 {
                let _b: BodyOnlyAlias = String::new();
                let _m: HashMap<u8, u8> = HashMap::new();
                let _ = unused_cf;
                1
            }
            fn private_fn() -> u32 { 10 }
        "#;

        let sigs = extract_public_signatures(AstLanguage::Rust, base).join("\n");
        assert!(sigs.contains("use crate::v1::UserId;"));
        assert!(sigs.contains("use crate::v1::UserRepo as RepoAlias;"));
        assert!(sigs.contains("use crate::prelude::*;"));
        assert!(sigs.contains("type LocalId = UserId;"));
        assert!(sigs.contains("const SEED: usize = 4;"));
        assert!(sigs.contains("const fn calc_len(n: usize) -> usize { n + SEED }"));
        // Unreferenced private items (and body-only items) remain excluded!
        assert!(!sigs.contains("UnusedType"));
        assert!(!sigs.contains("HashMap"));
        assert!(!sigs.contains("UnusedAlias"));
        assert!(!sigs.contains("BodyOnlyAlias"));
        assert!(!sigs.contains("UNUSED_CONST"));
        assert!(!sigs.contains("HIDDEN"));
        assert!(!sigs.contains("unused_cf()"));
        assert!(!sigs.contains("private_fn"));

        let h_base = public_api_hash(AstLanguage::Rust, base);
        assert!(!h_base.starts_with("exact:"));

        // Editing genuinely unreferenced items or non-const fn bodies preserves public_api_hash.
        let unref_edited = base
            .replace("UnusedType", "OtherUnused")
            .replace("HashMap", "BTreeMap")
            .replace("UnusedAlias = u64", "UnusedAlias = u128")
            .replace("BodyOnlyAlias = String", "BodyOnlyAlias = Vec<u8>")
            .replace("UNUSED_CONST: usize = 99", "UNUSED_CONST: usize = 100")
            .replace("HIDDEN: usize = 1", "HIDDEN: usize = 2")
            .replace(
                "const fn unused_cf() -> usize { 7 }",
                "const fn unused_cf() -> usize { 8 }",
            )
            .replace("10", "20")
            .replace("1\n", "2\n");
        assert_eq!(h_base, public_api_hash(AstLanguage::Rust, &unref_edited));

        // Wildcard `use` with zero unresolved external type refs in public signatures stays excluded.
        let wild_unused_v1 = r#"
            use crate::unused_wild::*;
            type Local = u32;
            pub fn ok(x: Local) -> u32 { x }
        "#;
        let wild_unused_v2 = wild_unused_v1.replace("unused_wild", "unused_wild_v2");
        assert!(
            !extract_public_signatures(AstLanguage::Rust, wild_unused_v1)
                .join("\n")
                .contains("unused_wild")
        );
        assert_eq!(
            public_api_hash(AstLanguage::Rust, wild_unused_v1),
            public_api_hash(AstLanguage::Rust, &wild_unused_v2)
        );

        // Editing any referenced private use/type/const/const_fn MUST invalidate public_api_hash.
        for variant in [
            base.replace("crate::v1::UserId", "crate::v2::UserId"),
            base.replace("UserRepo as RepoAlias", "UserRepoV2 as RepoAlias"),
            base.replace("crate::prelude::*", "crate::prelude_v2::*"),
            base.replace("type LocalId = UserId;", "type LocalId = u64;"),
            base.replace("const SEED: usize = 4;", "const SEED: usize = 8;"),
            base.replace("n + SEED", "n * SEED"),
        ] {
            assert_ne!(h_base, public_api_hash(AstLanguage::Rust, &variant));
        }

        // Cross-module and impl-header / impl-member private dependencies.
        let mod_and_impl = r#"
            type RootAlias = u32;
            const ROOT_N: usize = 4;
            type ImplTarget = InnerStruct;
            struct InnerStruct;
            pub mod sub {
                use super::RootAlias;
                pub fn api(x: RootAlias) -> [u8; super::ROOT_N] { [0; super::ROOT_N] }
            }
            impl ImplTarget {
                const PRIV_M: usize = 2;
                pub fn arr(&self) -> [u8; Self::PRIV_M] { [0; Self::PRIV_M] }
            }
        "#;
        let h_mod = public_api_hash(AstLanguage::Rust, mod_and_impl);
        assert!(!h_mod.starts_with("exact:"));
        assert_ne!(
            h_mod,
            public_api_hash(
                AstLanguage::Rust,
                &mod_and_impl.replace("RootAlias = u32", "RootAlias = u64")
            )
        );
        assert_ne!(
            h_mod,
            public_api_hash(
                AstLanguage::Rust,
                &mod_and_impl.replace("ROOT_N: usize = 4", "ROOT_N: usize = 8")
            )
        );
        assert_ne!(
            h_mod,
            public_api_hash(
                AstLanguage::Rust,
                &mod_and_impl.replace("ImplTarget = InnerStruct", "ImplTarget = OtherStruct")
            )
        );
        assert_ne!(
            h_mod,
            public_api_hash(
                AstLanguage::Rust,
                &mod_and_impl.replace("PRIV_M: usize = 2", "PRIV_M: usize = 5")
            )
        );

        // Self-imports (`use a::{self}`, `use a::b::{self}`), alias/name isolation,
        // empty inherent impl vs empty trait impl, and use_as_clause alias isolation.
        let edge_cases = r#"
            use single_mod::{self};
            use crate::m_self::{self, Other};
            use crate::deep::sub_self::{self};
            use crate::unused_self::{self};
            use crate::not_self_mod::{UnusedNotSelf};
            use crate::ext::{UsedExt, HiddenExt as UNUSED_ALIAS_CONST};

            mod m_inner {
                const UNUSED_ALIAS_CONST: usize = 1;
                type SameStruct = u16;
                const fn same_fn() -> usize { 7 }
            }
            type not_self_mod = u32;
            type UnusedImplAlias = PrivateItem;
            type EmptyTraitTarget = PubItem;
            struct PrivateItem;
            pub struct PubItem;
            pub struct SameStruct;
            pub fn same_fn() {}
            pub trait EmptyTrait {}
            impl EmptyTrait for EmptyTraitTarget {}
            impl UnusedImplAlias {
                fn private_only(&self) {}
            }
            pub fn use_imports(
                s: single_mod::Item,
                a: m_self::Item,
                b: sub_self::Item,
                c: UsedExt,
                d: not_self_mod,
            ) {}
        "#;
        let edge_sigs = extract_public_signatures(AstLanguage::Rust, edge_cases).join("\n");
        assert!(edge_sigs.contains("use single_mod::{self};"));
        assert!(edge_sigs.contains("use crate::m_self::{self, Other};"));
        assert!(edge_sigs.contains("use crate::deep::sub_self::{self};"));
        assert!(edge_sigs.contains("type EmptyTraitTarget = PubItem;"));
        assert!(!edge_sigs.contains("unused_self"));
        assert!(!edge_sigs.contains("UnusedNotSelf"));
        assert!(!edge_sigs.contains("SameStruct = u16"));
        assert!(!edge_sigs.contains("same_fn() -> usize"));
        assert!(!edge_sigs.contains("UnusedImplAlias"));
        assert!(!edge_sigs.contains("const UNUSED_ALIAS_CONST"));
    }

    #[test]
    fn issue_168_rust_cfg_attr_and_unsafe_export_attributes() {
        let src = r#"
            #[cfg_attr(unix, macro_export)]
            macro_rules! cfg_mac {
                () => { 1 };
            }
            #[cfg_attr(feature = "inner", macro_export(local_inner_macros))]
            macro_rules! cfg_mac_inner {
                () => { 2 };
            }
            #[cfg_attr(unix, no_mangle)]
            extern "C" fn cfg_abi(x: i32) -> i32 { x }
            #[cfg_attr(all(unix, not(miri)), export_name = "cfg_sym")]
            fn cfg_named() {}
            #[cfg_attr(unix, no_mangle)]
            static CFG_STAT: u32 = 1;
            #[cfg_attr(unix, unsafe(no_mangle))]
            extern "C" fn cfg_unsafe_abi() {}
            #[cfg_attr(unix, unsafe(export_name = "cfg_u_sym"))]
            fn cfg_unsafe_named() {}

            #[cfg_attr(no_mangle, inline)]
            fn pred_only_priv() {}
            #[cfg_attr(feature = "macro_export", inline)]
            macro_rules! pred_str_priv { () => { 1 }; }
            #[cfg_attr(unix, doc = "no_mangle")]
            fn doc_str_priv() {}
            #[cfg_attr(unix, macro_export = "bad")]
            macro_rules! bad_val_priv { () => { 1 }; }
            #[unsafe(inline)]
            fn unsafe_other_priv() {}
        "#;

        let sigs = extract_public_signatures(AstLanguage::Rust, src).join("\n");
        assert!(sigs.contains("macro_rules! cfg_mac"));
        assert!(sigs.contains("macro_rules! cfg_mac_inner"));
        assert!(sigs.contains("fn cfg_abi"));
        assert!(sigs.contains("fn cfg_named"));
        assert!(sigs.contains("static CFG_STAT"));
        assert!(sigs.contains("fn cfg_unsafe_abi"));
        assert!(sigs.contains("fn cfg_unsafe_named"));

        assert!(!sigs.contains("pred_only_priv"));
        assert!(!sigs.contains("pred_str_priv"));
        assert!(!sigs.contains("doc_str_priv"));
        assert!(!sigs.contains("bad_val_priv"));
        assert!(!sigs.contains("unsafe_other_priv"));

        let h = public_api_hash(AstLanguage::Rust, src);
        assert!(!h.starts_with("exact:"));
        for variant in [
            src.replace("() => { 1 };", "() => { 9 };"),
            src.replace("fn cfg_abi(x: i32)", "fn cfg_abi(x: i64)"),
            src.replace("cfg_sym", "cfg_sym_v2"),
            src.replace("CFG_STAT: u32 = 1", "CFG_STAT: u32 = 2"),
            src.replace("fn cfg_unsafe_abi()", "fn cfg_unsafe_abi_v2()"),
            src.replace("cfg_u_sym", "cfg_u_sym_v2"),
        ] {
            assert_ne!(h, public_api_hash(AstLanguage::Rust, &variant));
        }

        // Body-only edit on exported fn and private pred_only_priv preserves hash
        let body_edited = src.replace("-> i32 { x }", "-> i32 { x + 1 }").replace(
            "fn pred_only_priv() {}",
            "fn pred_only_priv() { let _ = 1; }",
        );
        assert_eq!(h, public_api_hash(AstLanguage::Rust, &body_edited));

        // Direct #[unsafe(no_mangle)] / #[unsafe(export_name = ...)] must also be exported
        let direct_unsafe = r#"
            #[unsafe(no_mangle)]
            extern "C" fn u_abi() -> i32 { 1 }
            #[unsafe(export_name = "u_sym")]
            fn u_named() {}
            #[unsafe(no_mangle)]
            static U_STAT: u32 = 1;
        "#;
        let direct_sigs = extract_public_signatures(AstLanguage::Rust, direct_unsafe).join("\n");
        assert!(direct_sigs.contains("fn u_abi"));
        assert!(direct_sigs.contains("fn u_named"));
        assert!(direct_sigs.contains("static U_STAT"));
        let hu = public_api_hash(AstLanguage::Rust, direct_unsafe);
        assert!(!hu.starts_with("exact:"));
        assert_ne!(
            hu,
            public_api_hash(AstLanguage::Rust, &direct_unsafe.replace("u_sym", "u_sym2"))
        );
        assert_ne!(
            hu,
            public_api_hash(
                AstLanguage::Rust,
                &direct_unsafe.replace("u_abi()", "u_abi2()")
            )
        );
        assert_ne!(
            hu,
            public_api_hash(
                AstLanguage::Rust,
                &direct_unsafe.replace("U_STAT: u32 = 1", "U_STAT: u32 = 2")
            )
        );
    }

    #[test]
    fn issue_168_ts_imports_uninit_typed_decls_default_params_and_template_normalizer() {
        // 1. import_statement bindings tracked when referenced by exported items
        let imp_param_v1 = r#"
            import { Foo } from "./a";
            export function useFoo(x: Foo): void {}
        "#;
        let imp_param_v2 = imp_param_v1.replace("./a", "./b");
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, imp_param_v1),
            public_api_hash(AstLanguage::TypeScript, &imp_param_v2)
        );

        let imp_reexport_v1 = r#"
            import { Foo as LocalFoo } from "./a";
            export { LocalFoo as PublicFoo };
        "#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, imp_reexport_v1),
            public_api_hash(
                AstLanguage::TypeScript,
                &imp_reexport_v1.replace("./a", "./b")
            )
        );

        let imp_default_v1 = r#"
            import Api from "./a";
            export default Api;
        "#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, imp_default_v1),
            public_api_hash(
                AstLanguage::TypeScript,
                &imp_default_v1.replace("./a", "./b")
            )
        );

        let imp_ns_v1 = r#"
            import * as Ns from "./a";
            export function f(x: Ns.Item): void {}
        "#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, imp_ns_v1),
            public_api_hash(AstLanguage::TypeScript, &imp_ns_v1.replace("./a", "./b"))
        );

        let imp_req_v1 = r#"
            import Req = require("./a");
            export function f(x: Req): void {}
        "#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, imp_req_v1),
            public_api_hash(AstLanguage::TypeScript, &imp_req_v1.replace("./a", "./b"))
        );

        // Unreferenced import used only in body remains AST-cuttable
        let imp_unused_v1 = r#"
            import { Unused } from "./a";
            export function ok(x: number): number { return Unused(x); }
        "#;
        let imp_unused_v2 = r#"
            import { Unused } from "./b";
            export function ok(x: number): number { return Unused(x + 1); }
        "#;
        assert!(!public_api_hash(AstLanguage::TypeScript, imp_unused_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, imp_unused_v1),
            public_api_hash(AstLanguage::TypeScript, imp_unused_v2)
        );

        // 2. Uninitialized typed exported declarations (`export let cur: Id;`, `export var x: Foo;`)
        let uninit_let_v1 = r#"
            type Id = string;
            export let cur: Id;
        "#;
        let uninit_let_v2 = r#"
            type Id = number;
            export let cur: Id;
        "#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, uninit_let_v1),
            public_api_hash(AstLanguage::TypeScript, uninit_let_v2)
        );

        let uninit_var_v1 = r#"
            import { Foo } from "./a";
            export var x: Foo;
        "#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, uninit_var_v1),
            public_api_hash(
                AstLanguage::TypeScript,
                &uninit_var_v1.replace("./a", "./b")
            )
        );

        // 3. Inferred default parameter values in exported functions / arrows / methods
        let def_fn_v1 = r#"
            const DEF = 42;
            export function f(x = DEF): void {}
        "#;
        let def_fn_v2 = r#"
            const DEF = "str";
            export function f(x = DEF): void {}
        "#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, def_fn_v1),
            public_api_hash(AstLanguage::TypeScript, def_fn_v2)
        );

        let def_imp_v1 = r#"
            import { DEF } from "./a";
            export const g = (x = DEF): void => {};
            export class C { m(x = DEF): void {} }
        "#;
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, def_imp_v1),
            public_api_hash(AstLanguage::TypeScript, &def_imp_v1.replace("./a", "./b"))
        );

        // Literal default parameter remains AST-cuttable on body edits
        let lit_def_v1 = r#"export function f(x = 1): number { return x; }"#;
        let lit_def_v2 = r#"export function f(x = 1): number { return x + 2; }"#;
        assert!(!public_api_hash(AstLanguage::TypeScript, lit_def_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, lit_def_v1),
            public_api_hash(AstLanguage::TypeScript, lit_def_v2)
        );

        // 4. WsNormalizer template-literal lexer state preservation across string/comment spans
        let tpl_tail_a = "export const MSG: string = `hi  ${ /* c1 */ \"a  b\" }  bye`;";
        let tpl_tail_b = "export const MSG: string = `hi  ${ /* c1 */ \"a  b\" } bye`;";
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, tpl_tail_a),
            public_api_hash(AstLanguage::TypeScript, tpl_tail_b)
        );

        let tpl_after_a = "export function f(a = `x ${ /* c1 */ \"y\" } z`,   b:  number): void {}";
        let tpl_after_b = "export function f(a = `x ${ /* c2 */ \"y\" } z`, b: number): void {}";
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, tpl_after_a),
            public_api_hash(AstLanguage::TypeScript, tpl_after_b)
        );

        let tpl_type_a = "export type Route = `GET  /${string}  end`;";
        let tpl_type_b = "export type Route = `GET  /${string} end`;";
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, tpl_type_a),
            public_api_hash(AstLanguage::TypeScript, tpl_type_b)
        );

        let tpl_nested_a =
            "export const NEST: string = `it's \"ok\"  ${ `in  ${ /* c1 */ 'x  y' }  mid` }  out`;";
        let tpl_nested_c =
            "export const NEST: string = `it's \"ok\"  ${ `in  ${ /* c2 */ 'x  y' }  mid` }  out`;";
        let tpl_nested_b =
            "export const NEST: string = `it's \"ok\"  ${ `in  ${ /* c1 */ 'x  y' }  mid` } out`;";
        assert_eq!(
            public_api_hash(AstLanguage::TypeScript, tpl_nested_a),
            public_api_hash(AstLanguage::TypeScript, tpl_nested_c)
        );
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, tpl_nested_a),
            public_api_hash(AstLanguage::TypeScript, tpl_nested_b)
        );

        // Comment between identifier and raw string prefix resets prev_ident
        assert_eq!(
            public_api_hash(AstLanguage::Rust, "pub const S: &str = r\"a  b\";"),
            public_api_hash(AstLanguage::Rust, "pub const S: &str = /* c */r\"a  b\";")
        );
        let mac_raw_a = "macro_rules! m { () => { ident/*c*/r\"a  b\" }; }\n#[macro_export]\nmacro_rules! pub_m { () => { ident/*c*/r\"a  b\" }; }";
        let mac_raw_b = "macro_rules! m { () => { ident/*c*/r\"a  b\" }; }\n#[macro_export]\nmacro_rules! pub_m { () => { ident/*c*/r\"a b\" }; }";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, mac_raw_a),
            public_api_hash(AstLanguage::Rust, mac_raw_b)
        );
    }

    #[test]
    fn ts_imported_types_and_decorators_preserve_sound_ast_early_cutoff() {
        let filter_v1 = r#"
            import {
                ArgumentsHost,
                BadRequestException,
                Catch,
                ExceptionFilter,
                HttpException,
            } from '@nestjs/common';
            import { Response } from 'express';
            import { ErrorResponse } from '../utils/exception.utils';

            @Catch(HttpException)
            export class HttpExceptionFilter implements ExceptionFilter {
                public catch(exception: BadRequestException, host: ArgumentsHost): void {
                    const ctx = host.switchToHttp();
                    const res = ctx.getResponse<Response>();
                    res.status(exception.getStatus()).json(this.format(exception));
                }

                private format(err: BadRequestException): ErrorResponse {
                    return { message: err.message };
                }
            }
        "#;
        let filter_v2_body_and_private_import = r#"
            import {
                ArgumentsHost,
                BadRequestException,
                Catch,
                ExceptionFilter,
                HttpException,
            } from '@nestjs/common';
            import { Response } from 'express-alt';
            import { ErrorResponse } from '../utils/exception-v2.utils';

            @Catch(HttpException)
            export class HttpExceptionFilter implements ExceptionFilter {
                public catch(exception: BadRequestException, host: ArgumentsHost): void {
                    // Internal comment edit and body refactor
                    const res = host.switchToHttp().getResponse<Response>();
                    res.status(400).json(this.format(exception));
                }

                private format(err: BadRequestException): ErrorResponse {
                    return { message: `wrapped:${err.message}` };
                }
            }
        "#;
        let h1 = public_api_hash(AstLanguage::TypeScript, filter_v1);
        assert!(
            !h1.starts_with("exact:"),
            "NestJS class using imported types/decorators must stay AST-cuttable, got {h1}"
        );
        assert_eq!(
            h1,
            public_api_hash(AstLanguage::TypeScript, filter_v2_body_and_private_import)
        );

        // Changing the referenced `@nestjs/common` import module path MUST invalidate the hash.
        let filter_v3_import_changed = filter_v1.replace("'@nestjs/common'", "'@nestjs/common-v2'");
        assert_ne!(
            h1,
            public_api_hash(AstLanguage::TypeScript, &filter_v3_import_changed)
        );

        // Changing the decorator argument or class heritage MUST invalidate the hash.
        let filter_v4_decorator_changed = filter_v1.replace("@Catch(HttpException)", "@Catch()");
        assert_ne!(
            h1,
            public_api_hash(AstLanguage::TypeScript, &filter_v4_decorator_changed)
        );

        // Decorator referencing a local (non-imported) binding must fall back to `exact:`.
        let local_deco = r#"
            const LOCAL_TAG = 'v1';
            function Tag(x: string): ClassDecorator { return () => {}; }
            @Tag(LOCAL_TAG)
            export class TaggedService {
                public run(): void {}
            }
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, local_deco).starts_with("exact:"),
            "decorator referencing local binding must remain exact"
        );

        // Declaration merging / shadowing an imported type with a local interface must stay `exact:`.
        let shadowed = r#"
            import { Foo } from "./a";
            interface Foo { extra: number; }
            export function f(x: Foo): void {}
        "#;
        assert!(
            public_api_hash(AstLanguage::TypeScript, shadowed).starts_with("exact:"),
            "shadowed/merged local declaration must remain exact"
        );

        // DisplayHeaderOnly (`extract_public_signatures_for_diff`) must not leak import statements.
        let diff_sigs = extract_public_signatures_for_diff(AstLanguage::TypeScript, filter_v1)
            .expect("valid TS must return Some");
        assert!(
            !diff_sigs
                .iter()
                .any(|s| s.trim_start().starts_with("import ")),
            "semantic diff signatures must not include imports: {diff_sigs:?}"
        );
    }

    #[test]
    fn issue_206_ast_enforces_size_timeout_depth_caps_and_linear_worklist() {
        // 1. Exact parse timeout boundary helper
        let limit = Duration::from_millis(500);
        assert!(!is_ast_parse_timed_out(Duration::from_millis(499), limit));
        assert!(is_ast_parse_timed_out(Duration::from_millis(500), limit));
        assert!(is_ast_parse_timed_out(Duration::from_millis(501), limit));

        // 2. Exact byte & zero-timeout parse boundaries
        let sample = "pub fn ok() {}";
        assert!(
            parse_ast_with_limits(
                AstLanguage::Rust,
                sample,
                sample.len(),
                MAX_AST_PARSE_TIMEOUT
            )
            .is_some()
        );
        assert!(
            parse_ast_with_limits(
                AstLanguage::Rust,
                sample,
                sample.len() - 1,
                MAX_AST_PARSE_TIMEOUT
            )
            .is_none()
        );
        let big_for_timeout = "pub fn ok() {}\n".repeat(2_000);
        assert!(
            parse_ast_with_limits(
                AstLanguage::Rust,
                &big_for_timeout,
                MAX_AST_SOURCE_BYTES,
                Duration::ZERO
            )
            .is_none()
        );

        // 3. MAX_AST_SOURCE_BYTES boundary on public_api_hash
        assert_eq!(MAX_AST_SOURCE_BYTES, 2_097_152);
        let mut exact_cap_src = sample.to_string();
        exact_cap_src.push_str(&" ".repeat(MAX_AST_SOURCE_BYTES - sample.len()));
        assert_eq!(exact_cap_src.len(), MAX_AST_SOURCE_BYTES);
        assert!(
            !public_api_hash(AstLanguage::Rust, &exact_cap_src).starts_with("exact:"),
            "source at exact MAX_AST_SOURCE_BYTES should still use AST hash"
        );
        let mut over_cap_src = exact_cap_src;
        over_cap_src.push(' ');
        assert_eq!(over_cap_src.len(), MAX_AST_SOURCE_BYTES + 1);
        assert!(
            public_api_hash(AstLanguage::Rust, &over_cap_src).starts_with("exact:"),
            "source exceeding MAX_AST_SOURCE_BYTES must fall back to exact hash"
        );

        // 4. Nested Rust mod depth cap: MAX_AST_WALK_DEPTH allowed, +1 falls back to exact:
        let build_nested_rust = |depth: usize| {
            let mut s = String::new();
            for i in 0..depth {
                s.push_str(&format!("pub mod m{i} {{"));
            }
            s.push_str("pub fn leaf() {}");
            for _ in 0..depth {
                s.push('}');
            }
            s
        };
        assert!(
            !public_api_hash(AstLanguage::Rust, &build_nested_rust(MAX_AST_WALK_DEPTH))
                .starts_with("exact:")
        );
        assert!(
            public_api_hash(
                AstLanguage::Rust,
                &build_nested_rust(MAX_AST_WALK_DEPTH + 1)
            )
            .starts_with("exact:")
        );

        // 5. Nested TypeScript namespace depth cap: MAX_AST_WALK_DEPTH allowed, +1 falls back to exact:
        let build_nested_ts = |depth: usize| {
            let mut s = String::new();
            for i in 0..depth {
                s.push_str(&format!("export namespace n{i} {{"));
            }
            s.push_str("export function leaf(): void {}");
            for _ in 0..depth {
                s.push('}');
            }
            s
        };
        assert!(
            !public_api_hash(
                AstLanguage::TypeScript,
                &build_nested_ts(MAX_AST_WALK_DEPTH)
            )
            .starts_with("exact:")
        );
        assert!(
            public_api_hash(
                AstLanguage::TypeScript,
                &build_nested_ts(MAX_AST_WALK_DEPTH + 1)
            )
            .starts_with("exact:")
        );

        // 6. Deeply nested Rust expression must not stack-overflow iterative walkers
        let deep_expr = format!(
            "pub const DEEP: i32 = {}1{};",
            "(".repeat(200),
            ")".repeat(200)
        );
        let deep_h = public_api_hash(AstLanguage::Rust, &deep_expr);
        assert!(!deep_h.starts_with("exact:"));

        // 7. Transitive private dependency chain + wildcard use resolved via O(N) worklist
        let mut chain_v1 = String::from("use ext_prelude::*;\n");
        let mut chain_v2 = String::from("use ext_prelude::*;\n");
        for i in 0..50 {
            let line = if i == 49 {
                format!("type T{i} = ExternalExt;\n")
            } else {
                format!("type T{i} = T{};\n", i + 1)
            };
            chain_v1.push_str(&line);
            chain_v2.push_str(&line);
        }
        chain_v1.push_str("pub fn api(x: T0) -> u32 { 1 }\n");
        chain_v2.push_str("pub fn api(x: T0) -> u32 { 2 }\n");
        let sigs = extract_public_signatures(AstLanguage::Rust, &chain_v1).join("\n");
        assert!(sigs.contains("type T0 = T1;"));
        assert!(sigs.contains("type T49 = ExternalExt;"));
        assert!(sigs.contains("use ext_prelude::*;"));
        assert_eq!(
            public_api_hash(AstLanguage::Rust, &chain_v1),
            public_api_hash(AstLanguage::Rust, &chain_v2)
        );
        let chain_v3 = chain_v1.replace("type T49 = ExternalExt;", "type T49 = OtherExt;");
        assert_ne!(
            public_api_hash(AstLanguage::Rust, &chain_v1),
            public_api_hash(AstLanguage::Rust, &chain_v3)
        );
    }

    #[test]
    fn issue_68_closes_five_ast_early_cutoff_soundness_holes() {
        // 1a. `pub async fn` (free and inherent impl) leaks Send/Sync auto-traits -> exact:
        let async_a = "pub async fn fetch(x: u32) -> u32 { x }";
        let async_b = "pub async fn fetch(x: u32) -> u32 { let rc = std::rc::Rc::new(x); *rc }";
        assert!(public_api_hash(AstLanguage::Rust, async_a).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, async_a),
            public_api_hash(AstLanguage::Rust, async_b)
        );

        let impl_async_a = "pub struct S;\nimpl S { pub async fn run(&self) -> u32 { 1 } }";
        let impl_async_b = "pub struct S;\nimpl S { pub async fn run(&self) -> u32 { 2 } }";
        assert!(public_api_hash(AstLanguage::Rust, impl_async_a).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, impl_async_a),
            public_api_hash(AstLanguage::Rust, impl_async_b)
        );

        // Private async fn and sync pub fn still allow AST cutoff.
        let priv_async_a = "pub fn ok(x: u32) -> u32 { x }\nasync fn internal() -> u32 { 1 }";
        let priv_async_b = "pub fn ok(x: u32) -> u32 { x + 0 }\nasync fn internal() -> u32 { 2 }";
        let h_pa = public_api_hash(AstLanguage::Rust, priv_async_a);
        assert!(!h_pa.starts_with("exact:"));
        assert_eq!(h_pa, public_api_hash(AstLanguage::Rust, priv_async_b));

        // 1b. `-> impl Trait` (direct and nested inside Option<impl Debug> and impl blocks) -> exact:
        let rpit_a = "pub fn iter() -> impl Iterator<Item = u32> { std::iter::once(1) }";
        let rpit_b = "pub fn iter() -> impl Iterator<Item = u32> { std::iter::once(2) }";
        assert!(public_api_hash(AstLanguage::Rust, rpit_a).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, rpit_a),
            public_api_hash(AstLanguage::Rust, rpit_b)
        );
        let rpit_nested = "pub fn maybe() -> Option<impl core::fmt::Debug> { Some(1u8) }";
        assert!(public_api_hash(AstLanguage::Rust, rpit_nested).starts_with("exact:"));
        let impl_rpit = "pub struct S;\nimpl S { pub fn f(&self) -> impl core::fmt::Debug { 1 } }";
        assert!(public_api_hash(AstLanguage::Rust, impl_rpit).starts_with("exact:"));

        // 2. Nested #[no_mangle], #[export_name], #[used], and #[link_section] force exact:
        for attr in [
            "#[no_mangle]",
            "#[export_name = \"sym\"]",
            "#[unsafe(no_mangle)]",
            "#[cfg_attr(unix, export_name = \"sym\")]",
        ] {
            let nested_fn = format!("pub fn outer() {{ {attr} fn hidden_sym() {{}} }}");
            assert!(
                public_api_hash(AstLanguage::Rust, &nested_fn).starts_with("exact:"),
                "nested fn attr {attr} must force exact"
            );
        }
        let nested_const_static =
            "pub const X: usize = { #[used] #[link_section = \".init\"] static S: u8 = 1; 0 };";
        assert!(public_api_hash(AstLanguage::Rust, nested_const_static).starts_with("exact:"));
        let nested_benign_static = "pub fn outer() { #[allow(unused)] static LOCAL: u8 = 1; }";
        assert!(!public_api_hash(AstLanguage::Rust, nested_benign_static).starts_with("exact:"));

        // 3. Top-level / private-mod #[used] and #[link_section] are tracked as export symbols.
        let used_a = "mod inner { #[used] static KEEP: u8 = 1; }";
        let used_b = "mod inner { #[used] static KEEP: u8 = 2; }";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, used_a),
            public_api_hash(AstLanguage::Rust, used_b)
        );
        let used_linker_a = "#[used(linker)] static KEEP: u8 = 1;";
        let used_linker_b = "#[used(linker)] static KEEP: u8 = 2;";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, used_linker_a),
            public_api_hash(AstLanguage::Rust, used_linker_b)
        );
        let ls_a = "#[link_section = \".sec\"] static S: u8 = 1;";
        let ls_b = "#[link_section = \".sec\"] static S: u8 = 2;";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, ls_a),
            public_api_hash(AstLanguage::Rust, ls_b)
        );
        let unsafe_ls_a = "#[unsafe(link_section = \".sec\")] static S: u8 = 1;";
        let unsafe_ls_b = "#[unsafe(link_section = \".other\")] static S: u8 = 1;";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, unsafe_ls_a),
            public_api_hash(AstLanguage::Rust, unsafe_ls_b)
        );
        let cfg_used_a = "#[cfg_attr(unix, used)] static S: u8 = 1;";
        let cfg_used_b = "#[cfg_attr(unix, used)] static S: u8 = 2;";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, cfg_used_a),
            public_api_hash(AstLanguage::Rust, cfg_used_b)
        );

        // 4. Private/sealed struct, enum, trait, and union exposed in public signatures.
        let wrap_a = "struct Inner { a: u32 }\npub struct Wrap(Inner);";
        let wrap_b = "struct Inner { a: u64 }\npub struct Wrap(Inner);";
        assert!(!public_api_hash(AstLanguage::Rust, wrap_a).starts_with("exact:"));
        assert_ne!(
            public_api_hash(AstLanguage::Rust, wrap_a),
            public_api_hash(AstLanguage::Rust, wrap_b)
        );
        let sealed_a = "trait Sealed { fn a(&self); }\npub trait Api: Sealed {}";
        let sealed_b = "trait Sealed { fn a(&self, x: u8); }\npub trait Api: Sealed {}";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, sealed_a),
            public_api_hash(AstLanguage::Rust, sealed_b)
        );
        let hidden_a = "mod detail { pub struct Hidden { pub x: u32 } }\npub fn get() -> detail::Hidden { todo!() }";
        let hidden_b = "mod detail { pub struct Hidden { pub x: i64 } }\npub fn get() -> detail::Hidden { todo!() }";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, hidden_a),
            public_api_hash(AstLanguage::Rust, hidden_b)
        );
        let chain_enum_a = "enum Leaf { A }\nstruct Mid(Leaf);\npub fn make(m: Mid) -> usize { 1 }";
        let chain_enum_b =
            "enum Leaf { A, B }\nstruct Mid(Leaf);\npub fn make(m: Mid) -> usize { 1 }";
        assert_ne!(
            public_api_hash(AstLanguage::Rust, chain_enum_a),
            public_api_hash(AstLanguage::Rust, chain_enum_b)
        );
        let unused_priv_a = "struct Unused { a: u32 }\npub fn ping() -> u32 { 1 }";
        let unused_priv_b = "struct Unused { a: u64 }\npub fn ping() -> u32 { 2 }";
        assert_eq!(
            public_api_hash(AstLanguage::Rust, unused_priv_a),
            public_api_hash(AstLanguage::Rust, unused_priv_b)
        );

        // 5. CommonJS exports in TypeScript/JavaScript force exact: while benign `.exports` stays AST.
        for cjs in [
            "module.exports = { a: 1 };",
            "module.exports.foo = () => 1;",
            "exports.bar = 42;",
            "module[\"exports\"] = {};",
            "module['exports'].nested = 1;",
            "Object.defineProperty(exports, \"x\", { value: 1 });",
            "Object.defineProperties(module.exports, { x: { value: 1 } });",
            "Object.assign(module.exports, { a: 1 });",
            "exports.count += 1;",
        ] {
            let h = public_api_hash(AstLanguage::TypeScript, cjs);
            assert!(h.starts_with("exact:"), "CommonJS `{cjs}` must force exact");
        }
        let benign_ts_a = "const o = { exports: 1 }; o.exports = 2;\nmodule.other = 1;\nfoo[\"exports\"] = 1;\nmodule[\"other\"] = 1;\nObject.assign(o, { x: 1 });\nObject.keys(module.exports);\nfoo.assign(module.exports, {});\nexport function ok(): number { return 1; }";
        let benign_ts_b = "const o = { exports: 1 }; o.exports = 2;\nmodule.other = 1;\nfoo[\"exports\"] = 1;\nmodule[\"other\"] = 1;\nObject.assign(o, { x: 1 });\nObject.keys(module.exports);\nfoo.assign(module.exports, {});\nexport function ok(): number { return 2; }";
        let h_bt = public_api_hash(AstLanguage::TypeScript, benign_ts_a);
        assert!(!h_bt.starts_with("exact:"), "benign obj.exports got {h_bt}");
        assert_eq!(h_bt, public_api_hash(AstLanguage::TypeScript, benign_ts_b));
    }

    #[test]
    fn issue_402_ts_scope_interns_barrel_imports_tracks_typed_defaults_and_caps_overflow() {
        // 1. Barrel import deduplication preserves sound AST early cutoff.
        let names = (0..500)
            .map(|i| format!("sym_{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let barrel_a = format!(
            "import {{ {names} }} from \"./barrel\";\n// comment a\nexport class C {{ x: sym_0; }}\n"
        );
        let barrel_b = format!(
            "import {{ {names} }} from \"./barrel\";\n// comment b\nexport class C {{ x: sym_0; }}\n"
        );
        let barrel_c =
            format!("import {{ {names} }} from \"./barrel-v2\";\nexport class C {{ x: sym_0; }}\n");
        let ha = public_api_hash(AstLanguage::TypeScript, &barrel_a);
        assert!(!ha.starts_with("exact:"), "barrel import should stay AST");
        assert_eq!(ha, public_api_hash(AstLanguage::TypeScript, &barrel_b));
        assert_ne!(ha, public_api_hash(AstLanguage::TypeScript, &barrel_c));

        // 2. Typed parameter default referencing an imported constant invalidates when import changes.
        let def_a = "import { DEFAULT_PORT } from \"./cfg\";\nexport function start(port: number = DEFAULT_PORT): void { const x = 1; }\n";
        let def_b = "import { DEFAULT_PORT } from \"./cfg\";\nexport function start(port: number = DEFAULT_PORT): void { const x = 2; }\n";
        let def_c = "import { DEFAULT_PORT } from \"./cfg-v2\";\nexport function start(port: number = DEFAULT_PORT): void { const x = 1; }\n";
        let h_def_a = public_api_hash(AstLanguage::TypeScript, def_a);
        assert!(!h_def_a.starts_with("exact:"));
        assert_eq!(h_def_a, public_api_hash(AstLanguage::TypeScript, def_b));
        assert_ne!(h_def_a, public_api_hash(AstLanguage::TypeScript, def_c));

        // 3. Import binding cap marks overflow cleanly at exact boundary.
        let cap_src = "import { a, b, c } from \"./m\";";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(cap_src, None).unwrap();
        let scope_ok =
            TsScope::default().extend_from_block_with_cap(tree.root_node(), cap_src.as_bytes(), 3);
        let scope_ov =
            TsScope::default().extend_from_block_with_cap(tree.root_node(), cap_src.as_bytes(), 2);
        assert!(
            !public_api_hash(AstLanguage::TypeScript, "export function f(): void {}")
                .starts_with("exact:")
        );
        // Verify exact boundary via helper check.
        let mut need_ok = false;
        let mut out_ok = Vec::new();
        let mut col_ok = TsCollector {
            src: cap_src.as_bytes(),
            out: &mut out_ok,
            needs_exact: &mut need_ok,
            mode: ExtractMode::HashSound,
            referenced_imports: HashSet::new(),
        };
        col_ok.collect_public(tree.root_node(), "", &scope_ok, 0);
        let mut need_ov = false;
        let mut out_ov = Vec::new();
        let mut col_ov = TsCollector {
            src: cap_src.as_bytes(),
            out: &mut out_ov,
            needs_exact: &mut need_ov,
            mode: ExtractMode::HashSound,
            referenced_imports: HashSet::new(),
        };
        col_ov.collect_public(tree.root_node(), "", &scope_ov, 0);
        assert!(!need_ok, "cap=3 should fit 3 bindings without overflow");
        assert!(need_ov, "cap=2 should overflow on 3 bindings");

        // Duplicate identical import statement for same binding does not consume a second slot,
        // while a distinct import statement for the same binding is still tracked.
        let dup_src = "import { A } from \"./a\";\nimport { A } from \"./a\";\n";
        let dup_tree = parser.parse(dup_src, None).unwrap();
        let dup_scope = TsScope::default().extend_from_block_with_cap(
            dup_tree.root_node(),
            dup_src.as_bytes(),
            1,
        );
        let mut need_dup = false;
        let mut out_dup = Vec::new();
        let mut col_dup = TsCollector {
            src: dup_src.as_bytes(),
            out: &mut out_dup,
            needs_exact: &mut need_dup,
            mode: ExtractMode::HashSound,
            referenced_imports: HashSet::new(),
        };
        col_dup.collect_public(dup_tree.root_node(), "", &dup_scope, 0);
        assert!(
            !need_dup,
            "duplicate identical import should deduplicate within cap=1"
        );

        let merge_a =
            "import { A } from \"./a\";\nimport { A } from \"./b\";\nexport class C { x: A; }\n";
        let merge_b =
            "import { A } from \"./a\";\nimport { A } from \"./b-v2\";\nexport class C { x: A; }\n";
        assert_ne!(
            public_api_hash(AstLanguage::TypeScript, merge_a),
            public_api_hash(AstLanguage::TypeScript, merge_b)
        );
    }
}
