// SPDX-License-Identifier: Apache-2.0

use super::normalize::{has_pub_visibility, is_comment_kind, node_code, signature_without_body};
use std::collections::{HashMap, HashSet, VecDeque};
use tree_sitter::Node;

pub(super) fn collect_rust_local_names(root: Node<'_>, src: &[u8], out: &mut HashSet<String>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            match child.kind() {
                "mod_item" => {
                    if let Some(name) = child.child_by_field_name("name") {
                        out.insert(node_code(name, src));
                    }
                    if let Some(body) = child.child_by_field_name("body") {
                        stack.push(body);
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
}

pub(super) fn collect_rust_use_bound_names(root: Node<'_>, src: &[u8], out: &mut HashSet<String>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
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
                        stack.push(path);
                    }
                    stack.push(list);
                }
            }
            "use_list" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn is_unsound_rust_pub_use(
    use_decl: Node<'_>,
    src: &[u8],
    local_names: &HashSet<String>,
) -> bool {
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

pub(super) fn use_clause_has_local_or_dynamic_ref(
    root: Node<'_>,
    src: &[u8],
    local_names: &HashSet<String>,
) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "self" | "super" | "use_wildcard" => return true,
            "identifier" => {
                if local_names.contains(&node_code(node, src)) {
                    return true;
                }
            }
            "use_as_clause" => {
                if let Some(path) = node.child_by_field_name("path") {
                    stack.push(path);
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
        }
    }
    false
}

pub(super) fn use_list_has_self(list: Node<'_>) -> bool {
    let mut cursor = list.walk();
    list.children(&mut cursor).any(|c| c.kind() == "self")
}

pub(super) fn is_use_wildcard(root: Node<'_>) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "use_wildcard" {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

pub(super) fn collect_rust_refs(
    root: Node<'_>,
    src: &[u8],
    stop_byte: usize,
    out: &mut HashSet<String>,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= stop_byte || is_comment_kind(node.kind()) {
            continue;
        }
        if matches!(node.kind(), "identifier" | "type_identifier") {
            out.insert(node_code(node, src));
            continue;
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
            stack.push(child);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExtractMode {
    HashSound,
    DisplayHeaderOnly,
}

pub(super) struct RustPrivateItem<'tree> {
    sig: String,
    bound_names: HashSet<String>,
    is_wildcard_use: bool,
    node: Node<'tree>,
}

pub(super) struct RustCollector<'a, 'tree> {
    src: &'a [u8],
    local_names: &'a HashSet<String>,
    mode: ExtractMode,
    pub(super) out: Vec<String>,
    public_refs: HashSet<String>,
    private_items: Vec<RustPrivateItem<'tree>>,
    pub(super) needs_exact: bool,
}

impl<'a, 'tree> RustCollector<'a, 'tree> {
    pub(super) fn new(src: &'a [u8], local_names: &'a HashSet<String>, mode: ExtractMode) -> Self {
        Self {
            src,
            local_names,
            mode,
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

    pub(super) fn collect_module(
        &mut self,
        node: Node<'tree>,
        in_public_scope: bool,
        mod_path: &mut Vec<String>,
        depth: usize,
    ) {
        if depth > super::MAX_AST_WALK_DEPTH {
            self.needs_exact = true;
            return;
        }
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
            if self.mode == ExtractMode::DisplayHeaderOnly && has_cfg_test_attr(&attrs, self.src) {
                continue;
            }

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
                    let opaque_leak = const_fn || has_opaque_body_leak(child, self.src);
                    if is_visible {
                        let sig = if opaque_leak && self.mode == ExtractMode::HashSound {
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
                        self.collect_module(body, is_pub, mod_path, depth + 1);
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
                    let opaque_leak = const_fn || has_opaque_body_leak(item, self.src);
                    if visible {
                        let sig = if opaque_leak && self.mode == ExtractMode::HashSound {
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

    pub(super) fn resolve_referenced_private_items(&mut self) {
        let mut name_to_items: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut wildcard_items: Vec<usize> = Vec::new();
        for (idx, item) in self.private_items.iter().enumerate() {
            if item.is_wildcard_use {
                wildcard_items.push(idx);
            }
            for name in &item.bound_names {
                name_to_items.entry(name.as_str()).or_default().push(idx);
            }
        }

        let mut seen_refs = std::mem::take(&mut self.public_refs);
        let mut worklist: VecDeque<String> = seen_refs.iter().cloned().collect();
        let mut included = vec![false; self.private_items.len()];
        let mut wildcards_triggered = false;
        let mut scratch_refs = HashSet::new();

        let enqueue_item = |idx: usize,
                            private_items: &[RustPrivateItem<'tree>],
                            src: &[u8],
                            included: &mut [bool],
                            seen_refs: &mut HashSet<String>,
                            worklist: &mut VecDeque<String>,
                            scratch_refs: &mut HashSet<String>| {
            let Some(slot) = included.get_mut(idx) else {
                return;
            };
            if *slot {
                return;
            }
            *slot = true;
            if let Some(item) = private_items.get(idx) {
                scratch_refs.clear();
                collect_rust_refs(item.node, src, usize::MAX, scratch_refs);
                for r in scratch_refs.drain() {
                    if seen_refs.insert(r.clone()) {
                        worklist.push_back(r);
                    }
                }
            }
        };

        while let Some(name) = worklist.pop_front() {
            if !wildcards_triggered && !self.local_names.contains(&name) {
                wildcards_triggered = true;
                for &idx in &wildcard_items {
                    enqueue_item(
                        idx,
                        &self.private_items,
                        self.src,
                        &mut included,
                        &mut seen_refs,
                        &mut worklist,
                        &mut scratch_refs,
                    );
                }
            }
            if let Some(indices) = name_to_items.get(name.as_str()) {
                for &idx in indices {
                    enqueue_item(
                        idx,
                        &self.private_items,
                        self.src,
                        &mut included,
                        &mut seen_refs,
                        &mut worklist,
                        &mut scratch_refs,
                    );
                }
            }
        }

        for (item, keep) in self.private_items.iter().zip(included) {
            if keep {
                self.out.push(item.sig.clone());
            }
        }
    }
}

pub(super) fn contains_unsound_nested_item(root: Node<'_>, src: &[u8]) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let mut pending_macro_export = false;
        let mut pending_export_symbol = false;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if is_comment_kind(child.kind()) {
                continue;
            }
            if child.kind() == "attribute_item" {
                if is_macro_export_attr(child, src) {
                    pending_macro_export = true;
                }
                if attr_item_matches(child, src, AttrTarget::ExportSymbol) {
                    pending_export_symbol = true;
                }
                continue;
            }
            let is_macro_export = std::mem::take(&mut pending_macro_export);
            let is_export_symbol = std::mem::take(&mut pending_export_symbol);
            match child.kind() {
                "impl_item" | "foreign_mod_item" => return true,
                "macro_definition" if is_macro_export => return true,
                "function_item" | "static_item" if is_export_symbol => return true,
                _ => stack.push(child),
            }
        }
    }
    false
}

pub(super) fn has_fn_modifier(func: Node<'_>, src: &[u8], modifier: &str) -> bool {
    let mut cursor = func.walk();
    for child in func.children(&mut cursor) {
        if child.kind() == "function_modifiers" {
            let mut mcursor = child.walk();
            if child
                .children(&mut mcursor)
                .any(|m| !m.is_named() && node_code(m, src) == modifier)
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn is_const_fn(func: Node<'_>, src: &[u8]) -> bool {
    has_fn_modifier(func, src, "const")
}

pub(super) fn is_async_fn(func: Node<'_>, src: &[u8]) -> bool {
    has_fn_modifier(func, src, "async")
}

pub(super) fn has_impl_trait_return(func: Node<'_>) -> bool {
    let Some(ret) = func.child_by_field_name("return_type") else {
        return false;
    };
    let mut stack = vec![ret];
    while let Some(node) = stack.pop() {
        if node.kind() == "abstract_type" {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

fn has_opaque_body_leak(func: Node<'_>, src: &[u8]) -> bool {
    is_async_fn(func, src) || has_impl_trait_return(func)
}

pub(super) fn qualify_rust(mod_path: &[String], sig: &str) -> String {
    if mod_path.is_empty() {
        sig.to_string()
    } else {
        format!("mod {}::{sig}", mod_path.join("::"))
    }
}

pub(super) fn with_attrs(attrs: &[Node<'_>], item_sig: &str, src: &[u8]) -> String {
    if attrs.is_empty() {
        item_sig.to_string()
    } else {
        let mut parts: Vec<String> = attrs.iter().map(|a| node_code(*a, src)).collect();
        parts.push(item_sig.to_string());
        parts.join(" ")
    }
}

pub(super) fn format_macro_export(attrs: &[Node<'_>], macro_sig: &str, src: &[u8]) -> String {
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
pub(super) enum AttrTarget {
    MacroExport,
    ExportSymbol,
}

pub(super) fn path_matches_attr_target(path: &str, has_value: bool, target: AttrTarget) -> bool {
    match target {
        AttrTarget::MacroExport => {
            !has_value && (path == "macro_export" || path.ends_with("::macro_export"))
        }
        AttrTarget::ExportSymbol => {
            path == "no_mangle"
                || path.ends_with("::no_mangle")
                || path == "export_name"
                || path.ends_with("::export_name")
                || path == "used"
                || path.ends_with("::used")
                || path == "link_section"
                || path.ends_with("::link_section")
        }
    }
}

pub(super) fn token_tree_matches_attr(
    root_tt: Node<'_>,
    src: &[u8],
    target: AttrTarget,
    root_skip_first_arg: bool,
) -> bool {
    let mut worklist = vec![(root_tt, root_skip_first_arg)];
    while let Some((tt, skip_first_arg)) = worklist.pop() {
        let mut children = Vec::new();
        let mut cursor = tt.walk();
        for c in tt.children(&mut cursor) {
            if !is_comment_kind(c.kind()) && !matches!(c.kind(), "(" | ")") {
                children.push(c);
            }
        }
        for tokens in children
            .split(|n| n.kind() == ",")
            .skip(usize::from(skip_first_arg))
        {
            if token_slice_matches_attr(tokens, src, target, &mut worklist) {
                return true;
            }
        }
    }
    false
}

pub(super) fn token_slice_matches_attr<'tree>(
    tokens: &[Node<'tree>],
    src: &[u8],
    target: AttrTarget,
    worklist: &mut Vec<(Node<'tree>, bool)>,
) -> bool {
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
            worklist.push((*tt, false));
            return false;
        }
        if path == "cfg_attr" {
            worklist.push((*tt, true));
            return false;
        }
    }
    let has_value = rest.first().is_some_and(|n| n.kind() == "=");
    path_matches_attr_target(&path, has_value, target)
}

pub(super) fn attr_item_matches(attr_item: Node<'_>, src: &[u8], target: AttrTarget) -> bool {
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

pub(super) fn is_macro_export_attr(attr_item: Node<'_>, src: &[u8]) -> bool {
    attr_item_matches(attr_item, src, AttrTarget::MacroExport)
}

pub(super) fn has_macro_export_attr(attrs: &[Node<'_>], src: &[u8]) -> bool {
    attrs.iter().any(|a| is_macro_export_attr(*a, src))
}

pub(super) fn has_export_symbol_attr(attrs: &[Node<'_>], src: &[u8]) -> bool {
    attrs
        .iter()
        .any(|a| attr_item_matches(*a, src, AttrTarget::ExportSymbol))
}

pub(super) fn has_cfg_test_attr(attrs: &[Node<'_>], src: &[u8]) -> bool {
    attrs.iter().any(|attr_item| {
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
        if path != "cfg" {
            return false;
        }
        let Some(tt) = attr.child_by_field_name("arguments") else {
            return false;
        };
        let mut inner = Vec::new();
        let mut tcursor = tt.walk();
        for n in tt.children(&mut tcursor) {
            if !is_comment_kind(n.kind()) && !matches!(n.kind(), "(" | ")") {
                inner.push(n);
            }
        }
        matches!(
            inner.as_slice(),
            [tok] if tok.kind() == "identifier" && node_code(*tok, src) == "test"
        )
    })
}
