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
            let mut collector = RustCollector::new(bytes, &local_names);
            collector.collect_module(root, true, &mut mod_path);
            collector.resolve_referenced_private_items();
            signatures = collector.out;
            needs_exact = collector.needs_exact;
        }
        AstLanguage::TypeScript | AstLanguage::Tsx => {
            let scope = TsScope::default();
            let mut collector = TsCollector {
                src: bytes,
                out: &mut signatures,
                needs_exact: &mut needs_exact,
            };
            collector.collect_public(root, "", &scope);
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
                if use_list_has_self(list)
                    && let Some(path) = node.child_by_field_name("path")
                {
                    collect_rust_use_bound_names(path, src, out);
                }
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

fn use_list_has_self(list: Node<'_>) -> bool {
    let mut cursor = list.walk();
    list.children(&mut cursor).any(|c| c.kind() == "self")
}

fn is_use_wildcard(node: Node<'_>) -> bool {
    if node.kind() == "use_wildcard" {
        return true;
    }
    let mut cursor = node.walk();
    node.children(&mut cursor).any(is_use_wildcard)
}

fn collect_rust_refs(node: Node<'_>, src: &[u8], stop_byte: usize, out: &mut HashSet<String>) {
    if node.start_byte() >= stop_byte || is_comment_kind(node.kind()) {
        return;
    }
    if matches!(node.kind(), "identifier" | "type_identifier") {
        out.insert(node_code(node, src));
        return;
    }
    let skip_field = match node.kind() {
        "function_item" | "struct_item" | "enum_item" | "trait_item" | "type_item"
        | "union_item" | "const_item" | "static_item" | "mod_item" | "enum_variant"
        | "associated_type" | "type_parameter" | "const_parameter" => Some("name"),
        "parameter" | "let_declaration" => Some("pattern"),
        "use_as_clause" => Some("alias"),
        _ => None,
    };
    let skip_id = skip_field
        .and_then(|f| node.child_by_field_name(f))
        .map(|n| n.id());
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if skip_id == Some(child.id()) {
            continue;
        }
        collect_rust_refs(child, src, stop_byte, out);
    }
}

struct RustPrivateItem<'tree> {
    sig: String,
    bound_names: HashSet<String>,
    is_wildcard_use: bool,
    node: Node<'tree>,
}

struct RustCollector<'a, 'tree> {
    src: &'a [u8],
    local_names: &'a HashSet<String>,
    out: Vec<String>,
    public_refs: HashSet<String>,
    private_items: Vec<RustPrivateItem<'tree>>,
    needs_exact: bool,
}

impl<'a, 'tree> RustCollector<'a, 'tree> {
    fn new(src: &'a [u8], local_names: &'a HashSet<String>) -> Self {
        Self {
            src,
            local_names,
            out: Vec::new(),
            public_refs: HashSet::new(),
            private_items: Vec::new(),
            needs_exact: false,
        }
    }

    fn record_private_named(&mut self, node: Node<'tree>, sig: String) {
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_code(name_node, self.src);
            if name != "_" {
                let mut bound_names = HashSet::new();
                bound_names.insert(name);
                self.private_items.push(RustPrivateItem {
                    sig,
                    bound_names,
                    is_wildcard_use: false,
                    node,
                });
            }
        }
    }

    fn collect_module(
        &mut self,
        node: Node<'tree>,
        in_public_scope: bool,
        mod_path: &mut Vec<String>,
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
                    self.out
                        .push(qualify_rust(mod_path, &node_code(child, self.src)));
                }
                continue;
            }
            let attrs = std::mem::take(&mut pending_attrs);

            match child.kind() {
                "macro_definition" => {
                    if has_macro_export_attr(&attrs, self.src) {
                        self.out.push(format_macro_export(
                            &attrs,
                            &node_code(child, self.src),
                            self.src,
                        ));
                    }
                }
                "macro_invocation" | "foreign_mod_item" | "expression_statement" => {
                    self.needs_exact = true;
                }
                "extern_crate_declaration" => {
                    if in_public_scope && has_pub_visibility(child, self.src) {
                        self.needs_exact = true;
                        self.out.push(qualify_rust(
                            mod_path,
                            &with_attrs(&attrs, &node_code(child, self.src), self.src),
                        ));
                    }
                }
                "function_item" => {
                    let is_visible = (in_public_scope && has_pub_visibility(child, self.src))
                        || has_export_symbol_attr(&attrs, self.src);
                    let const_fn = is_const_fn(child, self.src);
                    if is_visible {
                        let sig = if const_fn {
                            self.needs_exact = true;
                            collect_rust_refs(child, self.src, usize::MAX, &mut self.public_refs);
                            node_code(child, self.src)
                        } else {
                            let stop = child
                                .child_by_field_name("body")
                                .map_or(usize::MAX, |b| b.start_byte());
                            collect_rust_refs(child, self.src, stop, &mut self.public_refs);
                            signature_without_body(child, self.src, "block")
                        };
                        self.out
                            .push(qualify_rust(mod_path, &with_attrs(&attrs, &sig, self.src)));
                    } else if const_fn {
                        let sig = qualify_rust(
                            mod_path,
                            &with_attrs(&attrs, &node_code(child, self.src), self.src),
                        );
                        self.record_private_named(child, sig);
                    }
                    if let Some(body) = child.child_by_field_name("body")
                        && contains_unsound_nested_item(body, self.src)
                    {
                        self.needs_exact = true;
                    }
                }
                "struct_item" | "enum_item" | "trait_item" | "union_item" => {
                    if in_public_scope && has_pub_visibility(child, self.src) {
                        collect_rust_refs(child, self.src, usize::MAX, &mut self.public_refs);
                        self.out.push(qualify_rust(
                            mod_path,
                            &with_attrs(&attrs, &node_code(child, self.src), self.src),
                        ));
                    }
                }
                "type_item" => {
                    let sig = qualify_rust(
                        mod_path,
                        &with_attrs(&attrs, &node_code(child, self.src), self.src),
                    );
                    if in_public_scope && has_pub_visibility(child, self.src) {
                        collect_rust_refs(child, self.src, usize::MAX, &mut self.public_refs);
                        self.out.push(sig);
                    } else {
                        self.record_private_named(child, sig);
                    }
                }
                "const_item" | "static_item" => {
                    let is_visible = (in_public_scope && has_pub_visibility(child, self.src))
                        || (child.kind() == "static_item"
                            && has_export_symbol_attr(&attrs, self.src));
                    let sig = qualify_rust(
                        mod_path,
                        &with_attrs(&attrs, &node_code(child, self.src), self.src),
                    );
                    if is_visible {
                        collect_rust_refs(child, self.src, usize::MAX, &mut self.public_refs);
                        self.out.push(sig);
                    } else if child.kind() == "const_item" {
                        self.record_private_named(child, sig);
                    }
                    if let Some(val) = child.child_by_field_name("value")
                        && contains_unsound_nested_item(val, self.src)
                    {
                        self.needs_exact = true;
                    }
                }
                "use_declaration" => {
                    let sig = qualify_rust(
                        mod_path,
                        &with_attrs(&attrs, &node_code(child, self.src), self.src),
                    );
                    if in_public_scope && has_pub_visibility(child, self.src) {
                        if is_unsound_rust_pub_use(child, self.src, self.local_names) {
                            self.needs_exact = true;
                        }
                        collect_rust_refs(child, self.src, usize::MAX, &mut self.public_refs);
                        self.out.push(sig);
                    } else if let Some(arg) = child.child_by_field_name("argument") {
                        let mut bound_names = HashSet::new();
                        collect_rust_use_bound_names(arg, self.src, &mut bound_names);
                        let is_wildcard_use = is_use_wildcard(arg);
                        self.private_items.push(RustPrivateItem {
                            sig,
                            bound_names,
                            is_wildcard_use,
                            node: child,
                        });
                    }
                }
                "mod_item" => {
                    let is_pub = in_public_scope && has_pub_visibility(child, self.src);
                    if let Some(body) = child.child_by_field_name("body") {
                        let mod_name = child
                            .child_by_field_name("name")
                            .map(|n| node_code(n, self.src))
                            .unwrap_or_default();
                        if is_pub {
                            let header =
                                signature_without_body(child, self.src, "declaration_list");
                            self.out.push(qualify_rust(
                                mod_path,
                                &with_attrs(&attrs, &header, self.src),
                            ));
                        }
                        mod_path.push(mod_name);
                        self.collect_module(body, is_pub, mod_path);
                        mod_path.pop();
                    } else if is_pub {
                        self.out.push(qualify_rust(
                            mod_path,
                            &with_attrs(&attrs, &node_code(child, self.src), self.src),
                        ));
                    }
                }
                "impl_item" => {
                    let is_trait_impl = child.child_by_field_name("trait").is_some();
                    let header = with_attrs(
                        &attrs,
                        &signature_without_body(child, self.src, "declaration_list"),
                        self.src,
                    );
                    let body_opt = child.child_by_field_name("body");
                    let header_stop = body_opt.map_or(usize::MAX, |b| b.start_byte());
                    let emitted = body_opt.is_some_and(|body| {
                        self.collect_impl_members(body, is_trait_impl, &header, mod_path)
                    });
                    if is_trait_impl {
                        self.out.push(qualify_rust(mod_path, &header));
                    }
                    if is_trait_impl || emitted {
                        collect_rust_refs(child, self.src, header_stop, &mut self.public_refs);
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_impl_members(
        &mut self,
        body: Node<'tree>,
        is_trait_impl: bool,
        header: &str,
        mod_path: &[String],
    ) -> bool {
        let mut emitted = false;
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
                self.out.push(qualify_rust(
                    mod_path,
                    &format!("{header} :: {}", node_code(item, self.src)),
                ));
                emitted = true;
                continue;
            }
            let mattrs = std::mem::take(&mut member_attrs);
            match item.kind() {
                "macro_invocation" => {
                    self.needs_exact = true;
                }
                "function_item" => {
                    let visible = is_trait_impl
                        || has_pub_visibility(item, self.src)
                        || has_export_symbol_attr(&mattrs, self.src);
                    let const_fn = is_const_fn(item, self.src);
                    if visible {
                        let sig = if const_fn {
                            self.needs_exact = true;
                            collect_rust_refs(item, self.src, usize::MAX, &mut self.public_refs);
                            node_code(item, self.src)
                        } else {
                            let stop = item
                                .child_by_field_name("body")
                                .map_or(usize::MAX, |b| b.start_byte());
                            collect_rust_refs(item, self.src, stop, &mut self.public_refs);
                            signature_without_body(item, self.src, "block")
                        };
                        self.out.push(qualify_rust(
                            mod_path,
                            &format!("{header} :: {}", with_attrs(&mattrs, &sig, self.src)),
                        ));
                        emitted = true;
                    } else if const_fn {
                        let sig = qualify_rust(
                            mod_path,
                            &format!(
                                "{header} :: {}",
                                with_attrs(&mattrs, &node_code(item, self.src), self.src)
                            ),
                        );
                        self.record_private_named(item, sig);
                    }
                    if let Some(fbody) = item.child_by_field_name("body")
                        && contains_unsound_nested_item(fbody, self.src)
                    {
                        self.needs_exact = true;
                    }
                }
                "const_item" | "type_item" => {
                    let visible = is_trait_impl || has_pub_visibility(item, self.src);
                    let sig = qualify_rust(
                        mod_path,
                        &format!(
                            "{header} :: {}",
                            with_attrs(&mattrs, &node_code(item, self.src), self.src)
                        ),
                    );
                    if visible {
                        collect_rust_refs(item, self.src, usize::MAX, &mut self.public_refs);
                        self.out.push(sig);
                        emitted = true;
                    } else {
                        self.record_private_named(item, sig);
                    }
                    if item.kind() == "const_item"
                        && let Some(val) = item.child_by_field_name("value")
                        && contains_unsound_nested_item(val, self.src)
                    {
                        self.needs_exact = true;
                    }
                }
                _ => {}
            }
        }
        emitted
    }

    fn resolve_referenced_private_items(&mut self) {
        let mut refs = std::mem::take(&mut self.public_refs);
        let mut included = vec![false; self.private_items.len()];
        for _ in 0..self.private_items.len() {
            let mut changed = false;
            for (idx, item) in self.private_items.iter().enumerate() {
                if *included.get(idx).unwrap_or(&true) {
                    continue;
                }
                let matches_name = item.bound_names.iter().any(|n| refs.contains(n));
                let matches_wildcard =
                    item.is_wildcard_use && refs.iter().any(|r| !self.local_names.contains(r));
                if matches_name || matches_wildcard {
                    if let Some(slot) = included.get_mut(idx) {
                        *slot = true;
                    }
                    collect_rust_refs(item.node, self.src, usize::MAX, &mut refs);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        for (item, keep) in self.private_items.iter().zip(included) {
            if keep {
                self.out.push(item.sig.clone());
            }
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

#[derive(Clone, Copy)]
enum AttrTarget {
    MacroExport,
    ExportSymbol,
}

fn path_matches_attr_target(path: &str, has_value: bool, target: AttrTarget) -> bool {
    match target {
        AttrTarget::MacroExport => {
            !has_value && (path == "macro_export" || path.ends_with("::macro_export"))
        }
        AttrTarget::ExportSymbol => {
            path == "no_mangle"
                || path.ends_with("::no_mangle")
                || path == "export_name"
                || path.ends_with("::export_name")
        }
    }
}

fn token_tree_matches_attr(
    tt: Node<'_>,
    src: &[u8],
    target: AttrTarget,
    skip_first_arg: bool,
) -> bool {
    let mut children = Vec::new();
    let mut cursor = tt.walk();
    for c in tt.children(&mut cursor) {
        if !is_comment_kind(c.kind()) && !matches!(c.kind(), "(" | ")") {
            children.push(c);
        }
    }
    children
        .split(|n| n.kind() == ",")
        .skip(usize::from(skip_first_arg))
        .any(|tokens| token_slice_matches_attr(tokens, src, target))
}

fn token_slice_matches_attr(tokens: &[Node<'_>], src: &[u8], target: AttrTarget) -> bool {
    let split_at = tokens
        .iter()
        .position(|n| n.kind() == "=" || n.kind() == "token_tree")
        .unwrap_or(tokens.len());
    let path: String = tokens
        .get(..split_at)
        .unwrap_or_default()
        .iter()
        .map(|n| node_code(*n, src))
        .collect();
    let rest = tokens.get(split_at..).unwrap_or_default();
    if let [tt] = rest
        && tt.kind() == "token_tree"
    {
        if path == "unsafe" {
            return token_tree_matches_attr(*tt, src, target, false);
        }
        if path == "cfg_attr" {
            return token_tree_matches_attr(*tt, src, target, true);
        }
    }
    let has_value = rest.first().is_some_and(|n| n.kind() == "=");
    path_matches_attr_target(&path, has_value, target)
}

fn attr_item_matches(attr_item: Node<'_>, src: &[u8], target: AttrTarget) -> bool {
    let mut cursor = attr_item.walk();
    let Some(attr) = attr_item
        .children(&mut cursor)
        .find(|c| c.kind() == "attribute")
    else {
        return false;
    };
    let Some(path) = attr.named_child(0).map(|n| node_code(n, src)) else {
        return false;
    };
    let has_value = attr.child_by_field_name("value").is_some();
    if path_matches_attr_target(&path, has_value, target) {
        return true;
    }
    if !has_value && let Some(tt) = attr.child_by_field_name("arguments") {
        if path == "unsafe" {
            return token_tree_matches_attr(tt, src, target, false);
        }
        if path == "cfg_attr" {
            return token_tree_matches_attr(tt, src, target, true);
        }
    }
    false
}

fn is_macro_export_attr(attr_item: Node<'_>, src: &[u8]) -> bool {
    attr_item_matches(attr_item, src, AttrTarget::MacroExport)
}

fn has_macro_export_attr(attrs: &[Node<'_>], src: &[u8]) -> bool {
    attrs.iter().any(|a| is_macro_export_attr(*a, src))
}

fn has_export_symbol_attr(attrs: &[Node<'_>], src: &[u8]) -> bool {
    attrs
        .iter()
        .any(|a| attr_item_matches(*a, src, AttrTarget::ExportSymbol))
}

#[derive(Default, Clone)]
struct TsScope {
    all_names: HashSet<String>,
    type_names: HashSet<String>,
}

impl TsScope {
    fn extend_from_block(&self, node: Node<'_>, src: &[u8]) -> Self {
        let mut next = self.clone();
        let mut cursor = node.walk();
        for raw_child in node.children(&mut cursor) {
            let child = if raw_child.kind() == "expression_statement" {
                raw_child.named_child(0).unwrap_or(raw_child)
            } else {
                raw_child
            };
            match child.kind() {
                "function_declaration"
                | "generator_function_declaration"
                | "function_signature" => {
                    if let Some(name) = child.child_by_field_name("name") {
                        next.all_names.insert(node_code(name, src));
                    }
                }
                "class_declaration" | "abstract_class_declaration" | "enum_declaration" => {
                    if let Some(name) = child.child_by_field_name("name") {
                        let text = node_code(name, src);
                        next.all_names.insert(text.clone());
                        next.type_names.insert(text);
                    }
                }
                "interface_declaration" | "type_alias_declaration" => {
                    if let Some(name) = child.child_by_field_name("name") {
                        let text = node_code(name, src);
                        next.all_names.insert(text.clone());
                        next.type_names.insert(text);
                    }
                }
                "internal_module" | "module" => {
                    if let Some(name) = child.child_by_field_name("name")
                        && let Some(root_id) = leftmost_identifier(name, src)
                    {
                        next.all_names.insert(root_id.clone());
                        next.type_names.insert(root_id);
                    }
                }
                "import_statement" => {
                    let mut imported = HashSet::new();
                    collect_ts_import_names(child, src, &mut imported);
                    for name in imported {
                        next.all_names.insert(name.clone());
                        next.type_names.insert(name);
                    }
                }
                "import_alias" => {
                    if let Some(id) = child.named_child(0) {
                        let text = node_code(id, src);
                        next.all_names.insert(text.clone());
                        next.type_names.insert(text);
                    }
                }
                "lexical_declaration" | "variable_declaration" => {
                    let mut dcursor = child.walk();
                    for item in child.children(&mut dcursor) {
                        if item.kind() == "variable_declarator"
                            && let Some(name) = item.child_by_field_name("name")
                        {
                            collect_ts_pattern_names(name, src, &mut next.all_names);
                        }
                    }
                }
                _ => {}
            }
        }
        next
    }
}

fn leftmost_identifier(node: Node<'_>, src: &[u8]) -> Option<String> {
    if node.kind() == "identifier" {
        return Some(node_code(node, src));
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(found) = leftmost_identifier(child, src) {
            return Some(found);
        }
    }
    None
}

fn collect_ts_pattern_names(node: Node<'_>, src: &[u8], out: &mut HashSet<String>) {
    match node.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            out.insert(node_code(node, src));
        }
        "pair_pattern" => {
            if let Some(val) = node.child_by_field_name("value") {
                collect_ts_pattern_names(val, src, out);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(left) = node.child_by_field_name("left") {
                collect_ts_pattern_names(left, src, out);
            }
        }
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_ts_pattern_names(child, src, out);
            }
        }
        _ => {}
    }
}

fn collect_ts_import_names(node: Node<'_>, src: &[u8], out: &mut HashSet<String>) {
    match node.kind() {
        "import_specifier" => {
            if let Some(target) = node
                .child_by_field_name("alias")
                .or_else(|| node.child_by_field_name("name"))
                && target.kind() == "identifier"
            {
                out.insert(node_code(target, src));
            }
        }
        "identifier" => {
            out.insert(node_code(node, src));
        }
        "import_statement"
        | "import_clause"
        | "named_imports"
        | "namespace_import"
        | "import_require_clause" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_ts_import_names(child, src, out);
            }
        }
        _ => {}
    }
}

fn has_ts_local_ref_before(node: Node<'_>, src: &[u8], scope: &TsScope, stop_byte: usize) -> bool {
    if scope.all_names.is_empty() || node.start_byte() >= stop_byte {
        return false;
    }
    match node.kind() {
        "type_identifier" => scope.type_names.contains(&node_code(node, src)),
        "nested_type_identifier" => node
            .child_by_field_name("module")
            .and_then(|m| leftmost_identifier(m, src))
            .is_some_and(|id| scope.all_names.contains(&id)),
        "extends_clause" | "type_query" => contains_any_identifier_in(node, src, &scope.all_names),
        "required_parameter" | "optional_parameter" => {
            if node.child_by_field_name("type").is_none()
                && let Some(val) = node.child_by_field_name("value")
                && contains_any_identifier_in(val, src, &scope.all_names)
            {
                return true;
            }
            let mut cursor = node.walk();
            node.children(&mut cursor)
                .any(|c| has_ts_local_ref_before(c, src, scope, stop_byte))
        }
        _ => {
            let mut cursor = node.walk();
            node.children(&mut cursor)
                .any(|c| has_ts_local_ref_before(c, src, scope, stop_byte))
        }
    }
}

fn contains_any_identifier_in(node: Node<'_>, src: &[u8], names: &HashSet<String>) -> bool {
    if node.kind() == "identifier" {
        return names.contains(&node_code(node, src));
    }
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|c| contains_any_identifier_in(c, src, names))
}

struct TsCollector<'a> {
    src: &'a [u8],
    out: &'a mut Vec<String>,
    needs_exact: &'a mut bool,
}

impl TsCollector<'_> {
    fn collect_public(&mut self, node: Node<'_>, prefix: &str, outer_scope: &TsScope) {
        let src = self.src;
        let scope = outer_scope.extend_from_block(node, src);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "ambient_declaration" {
                if has_ts_local_ref_before(child, src, &scope, usize::MAX) {
                    *self.needs_exact = true;
                }
                self.out.push(apply_ts_prefix(
                    prefix,
                    &strip_trailing_semi(&node_code(child, src)),
                ));
                continue;
            }
            if child.kind() != "export_statement" {
                continue;
            }
            let export_decos: Vec<Node<'_>> = {
                let mut dcursor = child.walk();
                child
                    .children(&mut dcursor)
                    .filter(|c| c.kind() == "decorator")
                    .collect()
            };
            let is_default = has_token_child(child, "default");
            let export_kw = if is_default {
                "export default"
            } else {
                "export"
            };

            if has_token_child(child, "=") {
                *self.needs_exact = true;
                self.out.push(apply_ts_prefix(
                    prefix,
                    &strip_trailing_semi(&node_code(child, src)),
                ));
            } else if let Some(decl) = child.child_by_field_name("declaration") {
                self.collect_exported_decl(decl, prefix, export_kw, &export_decos, &scope);
            } else if let Some(val) = child.child_by_field_name("value") {
                let inner = unwrap_parens(val);
                match inner.kind() {
                    "arrow_function" | "function_expression" | "generator_function" => {
                        if inner.child_by_field_name("return_type").is_none() {
                            *self.needs_exact = true;
                        }
                        if let Some(body) = inner.child_by_field_name("body") {
                            if has_ts_local_ref_before(child, src, &scope, body.start_byte()) {
                                *self.needs_exact = true;
                            }
                            let sig = signature_before_node(child, src, body);
                            self.out.push(apply_ts_prefix(prefix, &sig));
                        } else {
                            self.out.push(apply_ts_prefix(
                                prefix,
                                &strip_trailing_semi(&node_code(child, src)),
                            ));
                        }
                    }
                    "class" => {
                        self.collect_class(inner, prefix, export_kw, &export_decos, &scope);
                    }
                    _ => {
                        if inner.kind() != "identifier"
                            || scope.all_names.contains(&node_code(inner, src))
                        {
                            *self.needs_exact = true;
                        }
                        self.out.push(apply_ts_prefix(
                            prefix,
                            &strip_trailing_semi(&node_code(child, src)),
                        ));
                    }
                }
            } else {
                // Re-exports and export clauses: `export { ... }`, `export { ... } from ...`, `export * from ...`, etc.
                if child.child_by_field_name("source").is_none()
                    && export_clause_references_local(child, src, &scope.all_names)
                {
                    *self.needs_exact = true;
                }
                self.out.push(apply_ts_prefix(
                    prefix,
                    &strip_trailing_semi(&node_code(child, src)),
                ));
            }
        }
    }

    fn collect_exported_decl(
        &mut self,
        decl: Node<'_>,
        prefix: &str,
        export_kw: &str,
        export_decos: &[Node<'_>],
        scope: &TsScope,
    ) {
        let src = self.src;
        match decl.kind() {
            "function_declaration" | "generator_function_declaration" => {
                if decl.child_by_field_name("return_type").is_none() {
                    *self.needs_exact = true;
                }
                let stop_byte = decl
                    .child_by_field_name("body")
                    .map_or(usize::MAX, |b| b.start_byte());
                if has_ts_local_ref_before(decl, src, scope, stop_byte) {
                    *self.needs_exact = true;
                }
                let sig = signature_without_body(decl, src, "statement_block");
                self.out
                    .push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
            }
            "function_signature"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "ambient_declaration" => {
                if has_ts_local_ref_before(decl, src, scope, usize::MAX) {
                    *self.needs_exact = true;
                }
                let sig = strip_trailing_semi(&node_code(decl, src));
                self.out
                    .push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
            }
            "import_alias" => {
                if let Some(target) = decl.named_child(1)
                    && leftmost_identifier(target, src)
                        .is_some_and(|id| scope.all_names.contains(&id))
                {
                    *self.needs_exact = true;
                }
                let sig = strip_trailing_semi(&node_code(decl, src));
                self.out
                    .push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
            }
            "class_declaration" | "abstract_class_declaration" => {
                self.collect_class(decl, prefix, export_kw, export_decos, scope);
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
                        let type_node = item.child_by_field_name("type");
                        if let Some(val) = item.child_by_field_name("value") {
                            let inner = unwrap_parens(val);
                            if matches!(
                                inner.kind(),
                                "arrow_function" | "function_expression" | "generator_function"
                            ) {
                                if type_node.is_none()
                                    && inner.child_by_field_name("return_type").is_none()
                                {
                                    *self.needs_exact = true;
                                }
                                let stop_byte = inner
                                    .child_by_field_name("body")
                                    .map_or(usize::MAX, |b| b.start_byte());
                                if has_ts_local_ref_before(item, src, scope, stop_byte) {
                                    *self.needs_exact = true;
                                }
                            } else if type_node
                                .is_none_or(|t| has_ts_local_ref_before(t, src, scope, usize::MAX))
                            {
                                *self.needs_exact = true;
                            }
                        } else if type_node
                            .is_none_or(|t| has_ts_local_ref_before(t, src, scope, usize::MAX))
                        {
                            *self.needs_exact = true;
                        }
                        let sig = extract_ts_declarator(item, src);
                        self.out
                            .push(apply_ts_prefix(prefix, &format!("{export_kw} {kw} {sig}")));
                    }
                }
            }
            "internal_module" | "module" => {
                if let Some(body) = decl.child_by_field_name("body") {
                    let header = signature_without_body(decl, src, "statement_block");
                    let full_header = apply_ts_prefix(prefix, &format!("{export_kw} {header}"));
                    self.out.push(full_header.clone());
                    self.collect_public(body, &full_header, scope);
                } else {
                    let sig = strip_trailing_semi(&node_code(decl, src));
                    self.out
                        .push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
                }
            }
            _ => {}
        }
    }

    fn collect_class(
        &mut self,
        class_node: Node<'_>,
        prefix: &str,
        export_kw: &str,
        export_decos: &[Node<'_>],
        scope: &TsScope,
    ) {
        let src = self.src;
        let body_opt = class_node.child_by_field_name("body");
        let stop_byte = body_opt.map_or(usize::MAX, |b| b.start_byte());
        if has_ts_local_ref_before(class_node, src, scope, stop_byte) {
            *self.needs_exact = true;
        }
        let header = signature_without_body(class_node, src, "class_body");
        let full_header = apply_ts_prefix(
            prefix,
            &prepend_ts_decos(export_decos, &format!("{export_kw} {header}"), src),
        );
        self.out.push(full_header.clone());

        let Some(body) = body_opt else {
            return;
        };
        let mut pending_decos = Vec::new();
        let mut cursor = body.walk();
        for member in body.children(&mut cursor) {
            if is_comment_kind(member.kind()) {
                continue;
            }
            if member.kind() == "decorator" {
                pending_decos.push(member);
                continue;
            }
            let decs = std::mem::take(&mut pending_decos);
            if is_private_ts_member(member, src) {
                continue;
            }
            match member.kind() {
                "method_definition" => {
                    let is_ctor = is_ts_constructor(member, src);
                    let is_setter = has_token_child(member, "set");
                    if !is_ctor && !is_setter && member.child_by_field_name("return_type").is_none()
                    {
                        *self.needs_exact = true;
                    }
                    let mstop = member
                        .child_by_field_name("body")
                        .map_or(usize::MAX, |b| b.start_byte());
                    if has_ts_local_ref_before(member, src, scope, mstop) {
                        *self.needs_exact = true;
                    }
                    let sig = prepend_ts_decos(
                        &decs,
                        &signature_without_body(member, src, "statement_block"),
                        src,
                    );
                    self.out.push(format!("{full_header} :: {sig}"));
                }
                "abstract_method_signature" | "method_signature" | "index_signature" => {
                    if has_ts_local_ref_before(member, src, scope, usize::MAX) {
                        *self.needs_exact = true;
                    }
                    let sig =
                        prepend_ts_decos(&decs, &strip_trailing_semi(&node_code(member, src)), src);
                    self.out.push(format!("{full_header} :: {sig}"));
                }
                "public_field_definition" => {
                    let has_type = member.child_by_field_name("type").is_some();
                    if let Some(val) = member.child_by_field_name("value") {
                        let inner = unwrap_parens(val);
                        if matches!(
                            inner.kind(),
                            "arrow_function" | "function_expression" | "generator_function"
                        ) {
                            if !has_type && inner.child_by_field_name("return_type").is_none() {
                                *self.needs_exact = true;
                            }
                            let fstop = inner
                                .child_by_field_name("body")
                                .map_or(usize::MAX, |b| b.start_byte());
                            if has_ts_local_ref_before(member, src, scope, fstop) {
                                *self.needs_exact = true;
                            }
                        } else if !has_type && !is_ts_simple_literal(inner) {
                            *self.needs_exact = true;
                        } else if let Some(type_node) = member.child_by_field_name("type")
                            && has_ts_local_ref_before(type_node, src, scope, usize::MAX)
                        {
                            *self.needs_exact = true;
                        }
                    } else if has_ts_local_ref_before(member, src, scope, usize::MAX) {
                        *self.needs_exact = true;
                    }
                    let sig =
                        prepend_ts_decos(&decs, &extract_ts_field_signature(member, src), src);
                    self.out.push(format!("{full_header} :: {sig}"));
                }
                _ => {}
            }
        }
    }
}

fn export_clause_references_local(
    export_stmt: Node<'_>,
    src: &[u8],
    local_names: &HashSet<String>,
) -> bool {
    if local_names.is_empty() {
        return false;
    }
    let mut cursor = export_stmt.walk();
    for child in export_stmt.children(&mut cursor) {
        if child.kind() == "export_clause" {
            let mut scursor = child.walk();
            for spec in child.children(&mut scursor) {
                if spec.kind() == "export_specifier"
                    && let Some(name) = spec.child_by_field_name("name")
                    && local_names.contains(&node_code(name, src))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn prepend_ts_decos(decos: &[Node<'_>], item_sig: &str, src: &[u8]) -> String {
    with_attrs(decos, item_sig, src)
}

fn is_ts_constructor(member: Node<'_>, src: &[u8]) -> bool {
    member
        .child_by_field_name("name")
        .is_some_and(|n| node_code(n, src) == "constructor")
}

fn is_ts_simple_literal(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "string" | "number" | "true" | "false" | "null" | "undefined"
    )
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
    if is_ts_constructor(member, src) {
        return false;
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

enum RangeSpan {
    Comment(usize, usize),
    Verbatim(usize, usize),
}

fn collect_special_ranges(node: Node<'_>, start: usize, end: usize, ranges: &mut Vec<RangeSpan>) {
    if node.end_byte() <= start || node.start_byte() >= end {
        return;
    }
    if is_comment_kind(node.kind()) {
        ranges.push(RangeSpan::Comment(
            node.start_byte().max(start),
            node.end_byte().min(end),
        ));
        return;
    }
    if node.kind() == "string" {
        ranges.push(RangeSpan::Verbatim(
            node.start_byte().max(start),
            node.end_byte().min(end),
        ));
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_special_ranges(child, start, end, ranges);
    }
}

fn utf8_slice(src: &[u8], start: usize, end: usize) -> &str {
    std::str::from_utf8(src.get(start..end).unwrap_or_default()).unwrap_or("")
}

fn normalized_range(node: Node<'_>, src: &[u8], start: usize, end: usize) -> String {
    let end = end.min(src.len());
    if start >= end {
        return String::new();
    }
    let mut spans = Vec::new();
    collect_special_ranges(node, start, end, &mut spans);
    if spans.is_empty() {
        return normalize_ws(utf8_slice(src, start, end));
    }
    let mut w = WsNormalizer::with_capacity(end - start);
    let mut pos = start;
    for span in spans {
        match span {
            RangeSpan::Comment(cs, ce) => {
                w.push_code(utf8_slice(src, pos, cs));
                w.push_comment();
                pos = ce;
            }
            RangeSpan::Verbatim(vs, ve) => {
                w.push_code(utf8_slice(src, pos, vs));
                w.push_verbatim(utf8_slice(src, vs, ve));
                pos = ve;
            }
        }
    }
    w.push_code(utf8_slice(src, pos, end));
    w.finish()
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
    let mut w = WsNormalizer::with_capacity(s.len());
    w.push_code(s);
    w.finish()
}

struct WsNormalizer {
    out: String,
    pending_space: bool,
    interp_depths: Vec<usize>,
    in_template_text: bool,
    prev_ident: bool,
}

impl WsNormalizer {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: String::with_capacity(cap),
            pending_space: false,
            interp_depths: Vec::new(),
            in_template_text: false,
            prev_ident: false,
        }
    }

    fn flush_space(&mut self) {
        if self.pending_space {
            if !self.out.is_empty() {
                self.out.push(' ');
            }
            self.pending_space = false;
        }
    }

    fn push_comment(&mut self) {
        if !self.out.is_empty() {
            self.pending_space = true;
        }
        self.prev_ident = false;
    }

    fn push_verbatim(&mut self, text: &str) {
        self.flush_space();
        self.out.push_str(text);
    }

    fn push_char(&mut self, ch: char) {
        if ch.is_whitespace() {
            if !self.out.is_empty() {
                self.pending_space = true;
            }
        } else {
            self.flush_space();
            self.out.push(ch);
        }
    }

    fn push_code(&mut self, mut rest: &str) {
        while !rest.is_empty() {
            if self.in_template_text {
                let Some(pos) = rest.find(['\\', '`', '$']) else {
                    self.push_verbatim(rest);
                    break;
                };
                let (before, at_delim) = rest.split_at(pos);
                self.push_verbatim(before);
                if let Some(after_bs) = at_delim.strip_prefix('\\') {
                    self.push_verbatim("\\");
                    if let Some(ch) = after_bs.chars().next() {
                        let (esc, next) = after_bs.split_at(ch.len_utf8());
                        self.push_verbatim(esc);
                        rest = next;
                    } else {
                        rest = after_bs;
                    }
                } else if let Some(after_bt) = at_delim.strip_prefix('`') {
                    self.push_verbatim("`");
                    self.in_template_text = false;
                    rest = after_bt;
                } else if let Some(after_open) = at_delim.strip_prefix("${") {
                    self.push_verbatim("${");
                    self.in_template_text = false;
                    self.interp_depths.push(0);
                    rest = after_open;
                } else {
                    self.push_verbatim("$");
                    rest = at_delim.strip_prefix('$').unwrap_or(at_delim);
                }
                continue;
            }
            let Some(ch) = rest.chars().next() else {
                break;
            };
            let was_ident = std::mem::replace(&mut self.prev_ident, false);
            if let Some(depth) = self.interp_depths.last_mut() {
                if ch == '{' {
                    *depth += 1;
                } else if ch == '}' {
                    if *depth == 0 {
                        self.interp_depths.pop();
                        self.push_verbatim("}");
                        self.in_template_text = true;
                        rest = rest.get(1..).unwrap_or_default();
                        continue;
                    }
                    *depth -= 1;
                }
            }
            if let Some(after_open) = rest.strip_prefix('"') {
                let (body, next) = split_quoted_literal(after_open);
                self.push_verbatim("\"");
                self.push_verbatim(body);
                rest = next;
            } else if !was_ident
                && let Some((prefix, after_prefix)) = strip_raw_prefix(rest)
                && let Some((body, next)) = split_raw_string_body(after_prefix)
            {
                self.push_verbatim(prefix);
                self.push_verbatim(body);
                rest = next;
            } else if let Some(after_open) = rest.strip_prefix('\'')
                && let Some((body, next)) = split_char_literal(after_open)
            {
                self.push_verbatim("'");
                self.push_verbatim(body);
                rest = next;
            } else if let Some(after_open) = rest.strip_prefix('`') {
                self.push_verbatim("`");
                self.in_template_text = true;
                rest = after_open;
            } else {
                self.push_char(ch);
                self.prev_ident = ch.is_ascii_alphanumeric() || ch == '_';
                rest = rest.get(ch.len_utf8()..).unwrap_or_default();
            }
        }
    }

    fn finish(self) -> String {
        self.out
    }
}

fn split_quoted_literal(after_open: &str) -> (&str, &str) {
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            chars.next();
        } else if ch == '"' {
            return after_open.split_at(idx + 1);
        }
    }
    (after_open, "")
}

fn strip_raw_prefix(rest: &str) -> Option<(&str, &str)> {
    if let Some(s) = rest.strip_prefix("br") {
        Some(("br", s))
    } else if let Some(s) = rest.strip_prefix("cr") {
        Some(("cr", s))
    } else {
        rest.strip_prefix('r').map(|s| ("r", s))
    }
}

fn split_raw_string_body(after_prefix: &str) -> Option<(&str, &str)> {
    let hashes = after_prefix.bytes().take_while(|&b| b == b'#').count();
    if !after_prefix
        .get(hashes..)
        .is_some_and(|s| s.starts_with('"'))
    {
        return None;
    }
    let open_len = hashes + 1;
    let close = format!("\"{}", "#".repeat(hashes));
    let total_len = match after_prefix
        .get(open_len..)
        .and_then(|tail| tail.find(&close))
    {
        Some(pos) => open_len + pos + close.len(),
        None => after_prefix.len(),
    };
    Some(after_prefix.split_at(total_len))
}

fn split_char_literal(after_open: &str) -> Option<(&str, &str)> {
    let mut ci = after_open.char_indices();
    let (_, first) = ci.next()?;
    if first == '\\' {
        ci.next()?;
        for (idx, ch) in ci {
            if ch == '\'' {
                return Some(after_open.split_at(idx + 1));
            }
            if ch == '\n' {
                return None;
            }
        }
        None
    } else if first != '\'' {
        let (idx, second) = ci.next()?;
        (second == '\'').then(|| after_open.split_at(idx + 1))
    } else {
        None
    }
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
}
