use crate::cas::sha256_hex;
use std::path::Path;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstLanguage {
    Rust,
    TypeScript,
}

impl AstLanguage {
    pub fn from_path(path: &Path) -> Option<Self> {
        match path.extension().and_then(|e| e.to_str()) {
            Some("rs") => Some(Self::Rust),
            Some("ts" | "tsx") => Some(Self::TypeScript),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "typescript" | "ts" => Some(Self::TypeScript),
            _ => None,
        }
    }
}

/// Computes a structural SHA-256 hash over only the public API signatures of a source file,
/// ignoring private items, function bodies, comments, and whitespace formatting.
pub fn public_api_hash(lang: AstLanguage, source: &str) -> String {
    let mut sigs = extract_public_signatures(lang, source);
    sigs.sort();
    let joined = sigs.join("\n");
    sha256_hex(joined.as_bytes())
}

/// Extracts normalized public API signatures using `tree-sitter`.
pub fn extract_public_signatures(lang: AstLanguage, source: &str) -> Vec<String> {
    let mut parser = Parser::new();
    let ts_lang = match lang {
        AstLanguage::Rust => tree_sitter_rust::LANGUAGE.into(),
        AstLanguage::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
    };
    if parser.set_language(&ts_lang).is_err() {
        return vec![];
    }
    let Some(tree) = parser.parse(source, None) else {
        return vec![];
    };

    let mut out = Vec::new();
    let bytes = source.as_bytes();
    match lang {
        AstLanguage::Rust => collect_rust_public(tree.root_node(), bytes, &mut out),
        AstLanguage::TypeScript => collect_ts_public(tree.root_node(), bytes, &mut out),
    }
    out
}

fn collect_rust_public(node: Node<'_>, src: &[u8], out: &mut Vec<String>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "function_item" => {
                if has_pub_visibility(child, src) {
                    out.push(signature_without_body(child, src, "block"));
                }
            }
            "struct_item" | "enum_item" | "trait_item" | "type_item" | "const_item" => {
                if has_pub_visibility(child, src) {
                    out.push(normalize_ws(&node_text(child, src)));
                }
            }
            "mod_item" => {
                if has_pub_visibility(child, src) {
                    if let Some(body) = child.child_by_field_name("body") {
                        collect_rust_public(body, src, out);
                    } else {
                        out.push(normalize_ws(&node_text(child, src)));
                    }
                }
            }
            "impl_item" => {
                // Capture `impl Type` header + any `pub fn` methods inside
                let header = signature_without_body(child, src, "declaration_list");
                if let Some(body) = child.child_by_field_name("body") {
                    let mut mcursor = body.walk();
                    for item in body.children(&mut mcursor) {
                        if item.kind() == "function_item" && has_pub_visibility(item, src) {
                            let sig = signature_without_body(item, src, "block");
                            out.push(format!("{header} :: {sig}"));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_ts_public(node: Node<'_>, src: &[u8], out: &mut Vec<String>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "export_statement" {
            let mut inner_cursor = child.walk();
            for inner in child.children(&mut inner_cursor) {
                match inner.kind() {
                    "function_declaration" => {
                        out.push(format!(
                            "export {}",
                            signature_without_body(inner, src, "statement_block")
                        ));
                    }
                    "interface_declaration" | "type_alias_declaration" | "enum_declaration" => {
                        out.push(format!("export {}", normalize_ws(&node_text(inner, src))));
                    }
                    "class_declaration" => {
                        let header = signature_without_body(inner, src, "class_body");
                        out.push(format!("export {header}"));
                    }
                    "lexical_declaration" => {
                        // Strip initializer bodies if arrow function, else keep declaration
                        out.push(format!(
                            "export {}",
                            signature_without_body(inner, src, "statement_block")
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
}

fn has_pub_visibility(node: Node<'_>, src: &[u8]) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            let text = node_text(child, src);
            return text.starts_with("pub");
        }
    }
    false
}

fn signature_without_body(node: Node<'_>, src: &[u8], body_kind: &str) -> String {
    let start = node.start_byte();
    let mut end = node.end_byte();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == body_kind {
            end = child.start_byte();
            break;
        }
    }
    let slice = std::str::from_utf8(&src[start..end]).unwrap_or("");
    normalize_ws(slice)
}

fn node_text(node: Node<'_>, src: &[u8]) -> String {
    std::str::from_utf8(&src[node.start_byte()..node.end_byte()])
        .unwrap_or("")
        .to_string()
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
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
            Some(AstLanguage::TypeScript)
        );
        assert_eq!(AstLanguage::from_path(Path::new("README.md")), None);

        assert_eq!(AstLanguage::from_name("rust"), Some(AstLanguage::Rust));
        assert_eq!(AstLanguage::from_name("RS"), Some(AstLanguage::Rust));
        assert_eq!(
            AstLanguage::from_name("typescript"),
            Some(AstLanguage::TypeScript)
        );
        assert_eq!(AstLanguage::from_name("ts"), Some(AstLanguage::TypeScript));
        assert_eq!(AstLanguage::from_name("python"), None);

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
}
