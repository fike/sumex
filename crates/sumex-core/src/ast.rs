use crate::cas::sha256_hex;
use std::collections::HashSet;
use std::path::Path;
use tree_sitter::{Node, Parser, Tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstLanguage {
    Rust,
    TypeScript,
    Tsx,
}

impl AstLanguage {
    pub fn from_path(path: &Path) -> Option<Self> {
        match path.extension().and_then(|e| e.to_str()) {
            Some("rs") => Some(Self::Rust),
            Some("ts") => Some(Self::TypeScript),
            Some("tsx") => Some(Self::Tsx),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "typescript" | "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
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
            _ => &[],
        }
    }
}

fn exact_hash(source: &str) -> String {
    format!("exact:{}", sha256_hex(source.as_bytes()))
}

fn parse_ast(lang: AstLanguage, source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    let ts_lang = match lang {
        AstLanguage::Rust => tree_sitter_rust::LANGUAGE.into(),
        AstLanguage::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        AstLanguage::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
    };
    parser.set_language(&ts_lang).ok()?;
    parser.parse(source, None)
}

struct ExtractedApi {
    signatures: Vec<String>,
    needs_exact: bool,
}

fn extract_from_tree(lang: AstLanguage, root: Node<'_>, bytes: &[u8]) -> ExtractedApi {
    let mut signatures = Vec::new();
    let mut needs_exact = false;
    match lang {
        AstLanguage::Rust => {
            let mut local_names = HashSet::new();
            collect_rust_local_names(root, bytes, &mut local_names);
            let mut mod_path = Vec::new();
            collect_rust_public(
                root,
                bytes,
                true,
                &mut mod_path,
                &local_names,
                &mut signatures,
                &mut needs_exact,
            );
        }
        AstLanguage::TypeScript | AstLanguage::Tsx => {
            collect_ts_public(root, bytes, "", &mut signatures);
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

fn collect_rust_local_names(node: Node<'_>, src: &[u8], out: &mut HashSet<String>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "mod_item" => {
                if let Some(name) = child.child_by_field_name("name") {
                    out.insert(node_code(name, src));
                }
                if let Some(body) = child.child_by_field_name("body") {
                    collect_rust_local_names(body, src, out);
                }
            }
            "struct_item" | "enum_item" | "trait_item" | "type_item" | "function_item"
            | "const_item" | "static_item" | "union_item" | "macro_definition" => {
                if let Some(name) = child.child_by_field_name("name") {
                    out.insert(node_code(name, src));
                }
            }
            "extern_crate_declaration" => {
                if let Some(target) = child
                    .child_by_field_name("alias")
                    .or_else(|| child.child_by_field_name("name"))
                {
                    out.insert(node_code(target, src));
                }
            }
            "use_declaration" if !has_pub_visibility(child, src) => {
                if let Some(arg) = child.child_by_field_name("argument") {
                    collect_rust_use_bound_names(arg, src, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_rust_use_bound_names(node: Node<'_>, src: &[u8], out: &mut HashSet<String>) {
    match node.kind() {
        "identifier" => {
            out.insert(node_code(node, src));
        }
        "scoped_identifier" => {
            if let Some(name) = node.child_by_field_name("name") {
                out.insert(node_code(name, src));
            }
        }
        "use_as_clause" => {
            if let Some(alias) = node.child_by_field_name("alias") {
                out.insert(node_code(alias, src));
            }
        }
        "scoped_use_list" => {
            if let Some(list) = node.child_by_field_name("list") {
                collect_rust_use_bound_names(list, src, out);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_rust_use_bound_names(child, src, out);
            }
        }
        _ => {}
    }
}

fn is_unsound_rust_pub_use(use_decl: Node<'_>, src: &[u8], local_names: &HashSet<String>) -> bool {
    let Some(arg) = use_decl.child_by_field_name("argument") else {
        return false;
    };
    if matches!(arg.kind(), "identifier" | "use_list")
        || (arg.kind() == "use_as_clause"
            && arg
                .child_by_field_name("path")
                .is_some_and(|p| p.kind() == "identifier"))
    {
        return true;
    }
    use_clause_has_local_or_dynamic_ref(arg, src, local_names)
}

fn use_clause_has_local_or_dynamic_ref(
    node: Node<'_>,
    src: &[u8],
    local_names: &HashSet<String>,
) -> bool {
    match node.kind() {
        "self" | "super" | "use_wildcard" => true,
        "identifier" => local_names.contains(&node_code(node, src)),
        "use_as_clause" => node
            .child_by_field_name("path")
            .is_some_and(|p| use_clause_has_local_or_dynamic_ref(p, src, local_names)),
        _ => {
            let mut cursor = node.walk();
            node.children(&mut cursor)
                .any(|c| use_clause_has_local_or_dynamic_ref(c, src, local_names))
        }
    }
}

fn collect_rust_public(
    node: Node<'_>,
    src: &[u8],
    in_public_scope: bool,
    mod_path: &mut Vec<String>,
    local_names: &HashSet<String>,
    out: &mut Vec<String>,
    needs_exact: &mut bool,
) {
    let mut pending_attrs = Vec::new();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        if child.kind() == "attribute_item" {
            pending_attrs.push(child);
            continue;
        }
        if child.kind() == "inner_attribute_item" {
            if in_public_scope {
                out.push(qualify_rust(mod_path, &node_code(child, src)));
            }
            continue;
        }
        let attrs = std::mem::take(&mut pending_attrs);

        match child.kind() {
            "macro_definition" => {
                if has_macro_export_attr(&attrs, src) {
                    out.push(format_macro_export(&attrs, &node_code(child, src), src));
                }
            }
            "macro_invocation" | "foreign_mod_item" | "expression_statement" => {
                *needs_exact = true;
            }
            "extern_crate_declaration" => {
                if in_public_scope && has_pub_visibility(child, src) {
                    *needs_exact = true;
                    out.push(qualify_rust(
                        mod_path,
                        &with_attrs(&attrs, &node_code(child, src), src),
                    ));
                }
            }
            "function_item" => {
                let is_visible = (in_public_scope && has_pub_visibility(child, src))
                    || has_export_symbol_attr(&attrs, src);
                if is_visible {
                    let sig = if is_const_fn(child, src) {
                        *needs_exact = true;
                        node_code(child, src)
                    } else {
                        signature_without_body(child, src, "block")
                    };
                    out.push(qualify_rust(mod_path, &with_attrs(&attrs, &sig, src)));
                }
                if let Some(body) = child.child_by_field_name("body")
                    && contains_unsound_nested_item(body, src)
                {
                    *needs_exact = true;
                }
            }
            "struct_item" | "enum_item" | "trait_item" | "type_item" | "union_item" => {
                if in_public_scope && has_pub_visibility(child, src) {
                    out.push(qualify_rust(
                        mod_path,
                        &with_attrs(&attrs, &node_code(child, src), src),
                    ));
                }
            }
            "const_item" | "static_item" => {
                let is_visible = (in_public_scope && has_pub_visibility(child, src))
                    || (child.kind() == "static_item" && has_export_symbol_attr(&attrs, src));
                if is_visible {
                    out.push(qualify_rust(
                        mod_path,
                        &with_attrs(&attrs, &node_code(child, src), src),
                    ));
                }
                if let Some(val) = child.child_by_field_name("value")
                    && contains_unsound_nested_item(val, src)
                {
                    *needs_exact = true;
                }
            }
            "use_declaration" => {
                if in_public_scope && has_pub_visibility(child, src) {
                    if is_unsound_rust_pub_use(child, src, local_names) {
                        *needs_exact = true;
                    }
                    out.push(qualify_rust(
                        mod_path,
                        &with_attrs(&attrs, &node_code(child, src), src),
                    ));
                }
            }
            "mod_item" => {
                let is_pub = in_public_scope && has_pub_visibility(child, src);
                if let Some(body) = child.child_by_field_name("body") {
                    if is_pub {
                        let header = signature_without_body(child, src, "declaration_list");
                        out.push(qualify_rust(mod_path, &with_attrs(&attrs, &header, src)));
                        let mod_name = child
                            .child_by_field_name("name")
                            .map(|n| node_code(n, src))
                            .unwrap_or_default();
                        mod_path.push(mod_name);
                        collect_rust_public(
                            body,
                            src,
                            true,
                            mod_path,
                            local_names,
                            out,
                            needs_exact,
                        );
                        mod_path.pop();
                    } else {
                        collect_rust_public(
                            body,
                            src,
                            false,
                            mod_path,
                            local_names,
                            out,
                            needs_exact,
                        );
                    }
                } else if is_pub {
                    out.push(qualify_rust(
                        mod_path,
                        &with_attrs(&attrs, &node_code(child, src), src),
                    ));
                }
            }
            "impl_item" => {
                let is_trait_impl = child.child_by_field_name("trait").is_some();
                let header = with_attrs(
                    &attrs,
                    &signature_without_body(child, src, "declaration_list"),
                    src,
                );
                if is_trait_impl {
                    out.push(qualify_rust(mod_path, &header));
                }
                if let Some(body) = child.child_by_field_name("body") {
                    collect_rust_impl_members(
                        body,
                        src,
                        is_trait_impl,
                        &header,
                        mod_path,
                        out,
                        needs_exact,
                    );
                }
            }
            _ => {}
        }
    }
}

fn collect_rust_impl_members(
    body: Node<'_>,
    src: &[u8],
    is_trait_impl: bool,
    header: &str,
    mod_path: &[String],
    out: &mut Vec<String>,
    needs_exact: &mut bool,
) {
    let mut member_attrs = Vec::new();
    let mut mcursor = body.walk();
    for item in body.children(&mut mcursor) {
        if is_comment_kind(item.kind()) {
            continue;
        }
        if item.kind() == "attribute_item" {
            member_attrs.push(item);
            continue;
        }
        if item.kind() == "inner_attribute_item" {
            out.push(qualify_rust(
                mod_path,
                &format!("{header} :: {}", node_code(item, src)),
            ));
            continue;
        }
        let mattrs = std::mem::take(&mut member_attrs);
        match item.kind() {
            "macro_invocation" => {
                *needs_exact = true;
            }
            "function_item" => {
                let visible = is_trait_impl
                    || has_pub_visibility(item, src)
                    || has_export_symbol_attr(&mattrs, src);
                if visible {
                    let sig = if is_const_fn(item, src) {
                        *needs_exact = true;
                        node_code(item, src)
                    } else {
                        signature_without_body(item, src, "block")
                    };
                    out.push(qualify_rust(
                        mod_path,
                        &format!("{header} :: {}", with_attrs(&mattrs, &sig, src)),
                    ));
                }
                if let Some(fbody) = item.child_by_field_name("body")
                    && contains_unsound_nested_item(fbody, src)
                {
                    *needs_exact = true;
                }
            }
            "const_item" | "type_item" => {
                let visible = is_trait_impl || has_pub_visibility(item, src);
                if visible {
                    let sig = node_code(item, src);
                    out.push(qualify_rust(
                        mod_path,
                        &format!("{header} :: {}", with_attrs(&mattrs, &sig, src)),
                    ));
                }
                if item.kind() == "const_item"
                    && let Some(val) = item.child_by_field_name("value")
                    && contains_unsound_nested_item(val, src)
                {
                    *needs_exact = true;
                }
            }
            _ => {}
        }
    }
}

fn contains_unsound_nested_item(node: Node<'_>, src: &[u8]) -> bool {
    let mut pending_macro_export = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        if child.kind() == "attribute_item" {
            if is_macro_export_attr(child, src) {
                pending_macro_export = true;
            }
            continue;
        }
        let is_macro_export = std::mem::take(&mut pending_macro_export);
        match child.kind() {
            "impl_item" | "foreign_mod_item" => return true,
            "macro_definition" if is_macro_export => return true,
            _ => {
                if contains_unsound_nested_item(child, src) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_const_fn(func: Node<'_>, src: &[u8]) -> bool {
    let mut cursor = func.walk();
    for child in func.children(&mut cursor) {
        if child.kind() == "function_modifiers" {
            let mut mcursor = child.walk();
            if child
                .children(&mut mcursor)
                .any(|m| !m.is_named() && node_code(m, src) == "const")
            {
                return true;
            }
        }
    }
    false
}

fn qualify_rust(mod_path: &[String], sig: &str) -> String {
    if mod_path.is_empty() {
        sig.to_string()
    } else {
        format!("mod {}::{sig}", mod_path.join("::"))
    }
}

fn with_attrs(attrs: &[Node<'_>], item_sig: &str, src: &[u8]) -> String {
    if attrs.is_empty() {
        item_sig.to_string()
    } else {
        let mut parts: Vec<String> = attrs.iter().map(|a| node_code(*a, src)).collect();
        parts.push(item_sig.to_string());
        parts.join(" ")
    }
}

fn format_macro_export(attrs: &[Node<'_>], macro_sig: &str, src: &[u8]) -> String {
    let mut other = Vec::new();
    let mut macro_exports = Vec::new();
    for attr in attrs {
        let code = node_code(*attr, src);
        if is_macro_export_attr(*attr, src) {
            macro_exports.push(code);
        } else {
            other.push(code);
        }
    }
    other.extend(macro_exports);
    other.push(macro_sig.to_string());
    other.join(" ")
}

fn attribute_path_and_has_value(attr_item: Node<'_>, src: &[u8]) -> Option<(String, bool)> {
    let mut cursor = attr_item.walk();
    for child in attr_item.children(&mut cursor) {
        if child.kind() == "attribute" {
            let has_value = child.child_by_field_name("value").is_some();
            let path = child.named_child(0).map(|n| node_code(n, src))?;
            return Some((path, has_value));
        }
    }
    None
}

fn is_macro_export_attr(attr_item: Node<'_>, src: &[u8]) -> bool {
    matches!(
        attribute_path_and_has_value(attr_item, src),
        Some((ref path, false)) if path == "macro_export" || path.ends_with("::macro_export")
    )
}

fn has_macro_export_attr(attrs: &[Node<'_>], src: &[u8]) -> bool {
    attrs.iter().any(|a| is_macro_export_attr(*a, src))
}

fn has_export_symbol_attr(attrs: &[Node<'_>], src: &[u8]) -> bool {
    attrs.iter().any(|a| {
        matches!(
            attribute_path_and_has_value(*a, src),
            Some((ref path, _))
                if path == "no_mangle"
                    || path.ends_with("::no_mangle")
                    || path == "export_name"
                    || path.ends_with("::export_name")
        )
    })
}

fn collect_ts_public(node: Node<'_>, src: &[u8], prefix: &str, out: &mut Vec<String>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() != "export_statement" {
            continue;
        }
        let is_default = has_token_child(child, "default");
        let export_kw = if is_default {
            "export default"
        } else {
            "export"
        };

        if let Some(decl) = child.child_by_field_name("declaration") {
            collect_ts_exported_decl(decl, src, prefix, export_kw, out);
        } else if let Some(val) = child.child_by_field_name("value") {
            let inner = unwrap_parens(val);
            match inner.kind() {
                "arrow_function" | "function_expression" | "generator_function" => {
                    if let Some(body) = inner.child_by_field_name("body") {
                        let sig = signature_before_node(child, src, body);
                        out.push(apply_ts_prefix(prefix, &sig));
                    } else {
                        out.push(apply_ts_prefix(
                            prefix,
                            &strip_trailing_semi(&node_code(child, src)),
                        ));
                    }
                }
                "class" => collect_ts_class(inner, src, prefix, export_kw, out),
                _ => out.push(apply_ts_prefix(
                    prefix,
                    &strip_trailing_semi(&node_code(child, src)),
                )),
            }
        } else {
            // Re-exports and export clauses: `export { ... } from ...`, `export * from ...`, etc.
            out.push(apply_ts_prefix(
                prefix,
                &strip_trailing_semi(&node_code(child, src)),
            ));
        }
    }
}

fn collect_ts_exported_decl(
    decl: Node<'_>,
    src: &[u8],
    prefix: &str,
    export_kw: &str,
    out: &mut Vec<String>,
) {
    match decl.kind() {
        "function_declaration" | "generator_function_declaration" => {
            let sig = signature_without_body(decl, src, "statement_block");
            out.push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
        }
        "function_signature"
        | "interface_declaration"
        | "type_alias_declaration"
        | "enum_declaration"
        | "ambient_declaration" => {
            let sig = strip_trailing_semi(&node_code(decl, src));
            out.push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
        }
        "class_declaration" | "abstract_class_declaration" => {
            collect_ts_class(decl, src, prefix, export_kw, out);
        }
        "lexical_declaration" | "variable_declaration" => {
            let kw = decl
                .child(0)
                .map(|c| node_code(c, src))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "const".to_string());
            let mut dcursor = decl.walk();
            for item in decl.children(&mut dcursor) {
                if item.kind() == "variable_declarator" {
                    let sig = extract_ts_declarator(item, src);
                    out.push(apply_ts_prefix(prefix, &format!("{export_kw} {kw} {sig}")));
                }
            }
        }
        "internal_module" => {
            let header = signature_without_body(decl, src, "statement_block");
            let full_header = apply_ts_prefix(prefix, &format!("{export_kw} {header}"));
            out.push(full_header.clone());
            if let Some(body) = decl.child_by_field_name("body") {
                collect_ts_public(body, src, &full_header, out);
            }
        }
        _ => {}
    }
}

fn collect_ts_class(
    class_node: Node<'_>,
    src: &[u8],
    prefix: &str,
    export_kw: &str,
    out: &mut Vec<String>,
) {
    let header = signature_without_body(class_node, src, "class_body");
    let full_header = apply_ts_prefix(prefix, &format!("{export_kw} {header}"));
    out.push(full_header.clone());

    let Some(body) = class_node.child_by_field_name("body") else {
        return;
    };
    let mut cursor = body.walk();
    for member in body.children(&mut cursor) {
        if is_private_ts_member(member, src) {
            continue;
        }
        match member.kind() {
            "method_definition" => {
                let sig = signature_without_body(member, src, "statement_block");
                out.push(format!("{full_header} :: {sig}"));
            }
            "abstract_method_signature" | "method_signature" | "index_signature" => {
                let sig = strip_trailing_semi(&node_code(member, src));
                out.push(format!("{full_header} :: {sig}"));
            }
            "public_field_definition" => {
                let sig = extract_ts_field_signature(member, src);
                out.push(format!("{full_header} :: {sig}"));
            }
            _ => {}
        }
    }
}

fn extract_ts_declarator(decl: Node<'_>, src: &[u8]) -> String {
    if let Some(val) = decl.child_by_field_name("value") {
        let inner = unwrap_parens(val);
        if matches!(
            inner.kind(),
            "arrow_function" | "function_expression" | "generator_function"
        ) && let Some(body) = inner.child_by_field_name("body")
        {
            return signature_before_node(decl, src, body);
        }
    }
    strip_trailing_semi(&node_code(decl, src))
}

fn extract_ts_field_signature(field: Node<'_>, src: &[u8]) -> String {
    if let Some(val) = field.child_by_field_name("value") {
        let inner = unwrap_parens(val);
        if matches!(
            inner.kind(),
            "arrow_function" | "function_expression" | "generator_function"
        ) && let Some(body) = inner.child_by_field_name("body")
        {
            return signature_before_node(field, src, body);
        }
        if field.child_by_field_name("type").is_some() {
            let mut cursor = field.walk();
            for child in field.children(&mut cursor) {
                if child.kind() == "=" {
                    return signature_before_node(field, src, child);
                }
            }
        }
    }
    strip_trailing_semi(&node_code(field, src))
}

fn is_private_ts_member(member: Node<'_>, src: &[u8]) -> bool {
    if let Some(name) = member.child_by_field_name("name")
        && name.kind() == "private_property_identifier"
    {
        return true;
    }
    let mut cursor = member.walk();
    for child in member.children(&mut cursor) {
        if child.kind() == "accessibility_modifier" && node_code(child, src) == "private" {
            return true;
        }
    }
    false
}

fn unwrap_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else {
            break;
        };
        node = inner;
    }
    node
}

fn has_token_child(node: Node<'_>, token_kind: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|c| !c.is_named() && c.kind() == token_kind)
}

fn apply_ts_prefix(prefix: &str, item: &str) -> String {
    if prefix.is_empty() {
        item.to_string()
    } else {
        format!("{prefix} :: {item}")
    }
}

fn strip_trailing_semi(s: &str) -> String {
    s.trim_end().trim_end_matches(';').trim_end().to_string()
}

fn has_pub_visibility(node: Node<'_>, src: &[u8]) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            let text = node_code(child, src);
            return text.starts_with("pub");
        }
    }
    false
}

fn is_comment_kind(kind: &str) -> bool {
    matches!(
        kind,
        "line_comment" | "block_comment" | "comment" | "html_comment"
    )
}

fn collect_comment_ranges(
    node: Node<'_>,
    start: usize,
    end: usize,
    ranges: &mut Vec<(usize, usize)>,
) {
    if node.end_byte() <= start || node.start_byte() >= end {
        return;
    }
    if is_comment_kind(node.kind()) {
        ranges.push((node.start_byte().max(start), node.end_byte().min(end)));
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_comment_ranges(child, start, end, ranges);
    }
}

fn normalized_range(node: Node<'_>, src: &[u8], start: usize, end: usize) -> String {
    let end = end.min(src.len());
    if start >= end {
        return String::new();
    }
    let mut comments = Vec::new();
    collect_comment_ranges(node, start, end, &mut comments);
    if comments.is_empty() {
        let slice = std::str::from_utf8(&src[start..end]).unwrap_or("");
        return normalize_ws(slice);
    }
    let mut buf = String::with_capacity(end - start);
    let mut pos = start;
    for (cs, ce) in comments {
        buf.push_str(std::str::from_utf8(&src[pos..cs]).unwrap_or(""));
        buf.push(' ');
        pos = ce;
    }
    buf.push_str(std::str::from_utf8(&src[pos..end]).unwrap_or(""));
    normalize_ws(&buf)
}

fn node_code(node: Node<'_>, src: &[u8]) -> String {
    normalized_range(node, src, node.start_byte(), node.end_byte())
}

fn signature_before_node(outer: Node<'_>, src: &[u8], stop_node: Node<'_>) -> String {
    normalized_range(outer, src, outer.start_byte(), stop_node.start_byte())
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
    normalized_range(node, src, start, end)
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
        assert_eq!(AstLanguage::from_name("python"), None);
        assert_eq!(
            AstLanguage::enabled_for("typescript"),
            &[AstLanguage::TypeScript, AstLanguage::Tsx]
        );
        assert_eq!(AstLanguage::enabled_for("tsx"), &[AstLanguage::Tsx]);
        assert_eq!(AstLanguage::enabled_for("rust"), &[AstLanguage::Rust]);
        assert!(AstLanguage::enabled_for("python").is_empty());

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

        // Non-const function modifiers (async / unsafe) and local non-exported macro_rules! inside fn body
        // must NOT trigger exact fallback.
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
        assert!(!public_api_hash(AstLanguage::Rust, async_unsafe_v1).starts_with("exact:"));
        assert_eq!(
            public_api_hash(AstLanguage::Rust, async_unsafe_v1),
            public_api_hash(AstLanguage::Rust, async_unsafe_v2)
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
}
